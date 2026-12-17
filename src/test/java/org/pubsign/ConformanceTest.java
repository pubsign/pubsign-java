// SPDX-License-Identifier: Apache-2.0
package org.pubsign;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ConformanceTest {
    @Test
    void goldenConformanceVectors10of10() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode root = mapper.readTree(Files.readString(Path.of("conformance/vectors.json")));
        JsonNode vectors = root.get("vectors");
        assertEquals(10, vectors.size(), "expected 10 golden conformance vectors");

        for (JsonNode v : vectors) {
            String id = v.get("id").asText();
            String desc = v.get("description").asText();
            boolean expectedOk = v.get("expected_ok").asBoolean();

            List<PubSign.Jwk> keys = new ArrayList<>();
            JsonNode jwksKeys = v.path("jwks_doc").path("keys");
            if (jwksKeys.isArray()) {
                for (JsonNode k : jwksKeys) {
                    keys.add(new PubSign.Jwk(
                        k.path("kty").asText(""),
                        k.path("crv").asText(""),
                        k.path("x").asText(""),
                        k.path("kid").asText("")
                    ));
                }
            }

            Map<String, String> headers = new HashMap<>();
            JsonNode hdrNode = v.path("headers");
            if (hdrNode.isObject()) {
                Iterator<Map.Entry<String, JsonNode>> it = hdrNode.fields();
                while (it.hasNext()) {
                    Map.Entry<String, JsonNode> e = it.next();
                    headers.put(e.getKey(), e.getValue().asText(""));
                }
            }

            PubSign.CheckResult res = PubSign.checkResponse(
                v.path("domain").asText(""),
                v.path("dns_txt").asText(""),
                v.path("dns_cname").isNull() ? null : v.path("dns_cname").asText(null),
                keys,
                v.path("authority").asText(""),
                v.path("path").asText(""),
                headers,
                v.path("body").asText("").getBytes(StandardCharsets.UTF_8),
                v.hasNonNull("now") ? v.get("now").asLong() : null,
                v.path("check_type").asText(null),
                v.hasNonNull("target_domain") ? v.get("target_domain").asText() : null
            );

            assertEquals(expectedOk, res.ok(),
                id + " (" + desc + "): got ok=" + res.ok() + " (err=" + res.error() + "), want ok=" + expectedOk);
        }
    }
}
