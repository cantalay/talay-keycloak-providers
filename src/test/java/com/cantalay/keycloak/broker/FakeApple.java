package com.cantalay.keycloak.broker;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.testcontainers.Testcontainers;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/** Apple'ın /auth/revoke ucunun yerini tutar; ilk isteğe 503 döner (yeniden deneme de sınanır). */
record FakeApple(int port, KeyPair keys, BlockingQueue<String> requests) {

    static FakeApple start() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            BlockingQueue<String> requests = new LinkedBlockingQueue<>();
            HttpServer server = HttpServer.create(new InetSocketAddress(0), 0);
            boolean[] failed = {false};
            server.createContext("/auth/revoke", exchange -> {
                String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                if (failed[0]) {
                    requests.add(body);
                }
                exchange.sendResponseHeaders(failed[0] ? 200 : 503, -1);
                failed[0] = true;
                exchange.close();
            });
            server.start();
            Testcontainers.exposeHostPorts(server.getAddress().getPort());
            return new FakeApple(server.getAddress().getPort(), generator.generateKeyPair(), requests);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    String p8() {
        return Base64.getEncoder().encodeToString(keys.getPrivate().getEncoded());
    }

    String await() throws InterruptedException {
        String request = requests.poll(20, TimeUnit.SECONDS);
        assertThat(request).as("Apple'a iptal isteği").isNotNull();
        return request;
    }

    JsonNode verify(String jwt) throws Exception {
        String[] parts = jwt.split("\\.");
        Signature signature = Signature.getInstance("SHA256withECDSAinP1363Format");
        signature.initVerify(keys.getPublic());
        signature.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
        assertThat(signature.verify(Base64.getUrlDecoder().decode(parts[2]))).isTrue();
        return new ObjectMapper().readTree(Base64.getUrlDecoder().decode(parts[1]));
    }
}
