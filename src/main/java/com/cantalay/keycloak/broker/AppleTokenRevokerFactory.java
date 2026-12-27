package com.cantalay.keycloak.broker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Kullanıcı silinince Apple ile giriş iznini Apple'da iptal eder (App Store 5.1.1(v), Apple TN3194): kullanıcının iPhone
 * ayarlarındaki "Apple ile Giriş" listesinden uygulama kalkar. Hesabı kim silerse silsin (auth-gateway, uygulama arka ucu,
 * yönetim konsolu) çalışır.
 *
 * <p>Önkoşul: kimlik sağlayıcıda {@code storeToken} açık (Apple'ın yenileme belirteci bağda saklanır); kapalıysa bir şey
 * yapmaz. İstek silme işlemi veritabanında kesinleştikten sonra ve ayrı iş parçacığında gider: Apple'a ulaşılamaması
 * silmeyi ne bozar ne bekletir; üç denemeden sonra günlüğe düşer. Belirteç ve anahtar günlüğe yazılmaz.
 *
 * <p>Olay dinleyicisi olarak yalnız açılışta yüklenmek için kayıtlıdır; realm'in dinleyici listesine eklenmesi gerekmez.
 */
public final class AppleTokenRevokerFactory implements EventListenerProviderFactory {

    public static final String PROVIDER_ID = "apple-token-revoker";
    private static final Logger LOG = Logger.getLogger(AppleTokenRevokerFactory.class);
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String AUDIENCE = "https://appleid.apple.com";
    private static final List<Duration> WAITS = List.of(Duration.ZERO, Duration.ofSeconds(5), Duration.ofSeconds(30));

    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    private URI revokeUrl;
    private String brokerProviderId;

    @Override
    public void init(Config.Scope config) {
        revokeUrl = URI.create(config.get("url", AUDIENCE + "/auth/revoke"));
        brokerProviderId = config.get("brokerProviderId", "apple"); // yalnız testte değişir
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        factory.register(event -> {
            if (event instanceof UserModel.UserPreRemovedEvent removed) {
                try {
                    onUserRemoved(removed.getKeycloakSession(), removed.getRealm(), removed.getUser());
                } catch (RuntimeException e) {
                    LOG.warnf(e, "Apple izni iptal edilemedi (realm %s): bağ okunamadı", removed.getRealm().getName());
                }
            }
        });
    }

    private void onUserRemoved(KeycloakSession session, RealmModel realm, UserModel user) {
        List<FederatedIdentityModel> links = session.users().getFederatedIdentitiesStream(realm, user).toList();
        for (FederatedIdentityModel link : links) {
            IdentityProviderModel idp = session.identityProviders().getByAlias(link.getIdentityProvider());
            String token = refreshToken(link.getToken());
            if (idp == null || !brokerProviderId.equals(idp.getProviderId()) || token == null) {
                continue;
            }
            Map<String, String> config = Map.copyOf(idp.getConfig());
            String realmName = realm.getName();
            session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
                @Override
                protected void commitImpl() {
                    Thread.ofVirtual().name("apple-revoke").start(() -> revoke(realmName, config, token));
                }

                @Override
                protected void rollbackImpl() {
                    // kullanıcı silinmedi
                }
            });
        }
    }

    /** Bağdaki belirteç, sağlayıcının belirteç yanıtının JSON'udur. */
    static String refreshToken(String stored) {
        if (stored == null || stored.isBlank()) {
            return null;
        }
        try {
            JsonNode token = JSON.readTree(stored).path("refresh_token");
            return token.isTextual() && !token.asText().isBlank() ? token.asText() : null;
        } catch (IOException e) {
            return null;
        }
    }

    private void revoke(String realm, Map<String, String> config, String token) {
        String failure = "";
        for (Duration wait : WAITS) {
            try {
                Thread.sleep(wait);
                String body = "client_id=" + enc(config.get("clientId")) + "&client_secret=" + enc(clientSecret(config, Instant.now()))
                        + "&token=" + enc(token) + "&token_type_hint=refresh_token";
                HttpResponse<String> response = http.send(HttpRequest.newBuilder(revokeUrl).timeout(Duration.ofSeconds(15))
                        .header("Content-Type", "application/x-www-form-urlencoded")
                        .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
                if (response.statusCode() == 200) {
                    LOG.infof("Apple izni iptal edildi (realm %s)", realm);
                    return;
                }
                failure = "HTTP " + response.statusCode();
                if (response.statusCode() < 500 && response.statusCode() != 429) {
                    break; // istek yanlış; yinelemek sonucu değiştirmez
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (IOException | GeneralSecurityException | RuntimeException e) {
                failure = e.getClass().getSimpleName(); // ileti anahtar ya da belirteç taşıyabilir
            }
        }
        LOG.warnf("Apple izni iptal edilemedi (realm %s): %s", realm, failure);
    }

    /** Apple istemci sırrı: ekibin .p8 anahtarıyla imzalı kısa ömürlü ES256 JWT. Anahtar, Apple sağlayıcısının clientSecret alanıdır. */
    static String clientSecret(Map<String, String> config, Instant now) throws GeneralSecurityException {
        String key = config.get("clientSecret").replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
        PrivateKey privateKey = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(key)));
        String header = JSON.createObjectNode().put("alg", "ES256").put("kid", config.get("keyId")).toString();
        String payload = JSON.createObjectNode().put("iss", config.get("teamId")).put("iat", now.getEpochSecond())
                .put("exp", now.getEpochSecond() + 300).put("aud", AUDIENCE).put("sub", config.get("clientId")).toString();
        String content = b64(header.getBytes(StandardCharsets.UTF_8)) + "." + b64(payload.getBytes(StandardCharsets.UTF_8));
        Signature signature = Signature.getInstance("SHA256withECDSAinP1363Format");
        signature.initSign(privateKey);
        signature.update(content.getBytes(StandardCharsets.US_ASCII));
        return content + "." + b64(signature.sign());
    }

    private static String b64(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String enc(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return new EventListenerProvider() {
            @Override
            public void onEvent(Event event) {
            }

            @Override
            public void onEvent(AdminEvent event, boolean includeRepresentation) {
            }

            @Override
            public void close() {
            }
        };
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public void close() {
        http.close();
    }
}
