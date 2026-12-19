// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Trooth, LLC
package org.pubsign;

import java.net.IDN;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class PubSign {
    public static final String VERSION = "1.1.0";

    // ASN.1 DER SubjectPublicKeyInfo prefix for raw 32-byte Ed25519 public keys
    private static final byte[] ED25519_SPKI_PREFIX = new byte[] {
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    private static final Pattern RE_SIG_INPUT = Pattern.compile("^([a-z0-9_-]+)=(\\([^)]*\\))(.*)$");
    private static final Pattern RE_SIG_VAL = Pattern.compile("^([a-z0-9_-]+)=:([A-Za-z0-9+/=]+):$");
    private static final Pattern RE_ALG = Pattern.compile(";alg=\"([^\"]+)\"");
    private static final Pattern RE_EXP = Pattern.compile(";expires=(\\d+)");
    private static final Pattern RE_CRE = Pattern.compile(";created=(\\d+)");
    private static final Pattern RE_PROMPT = Pattern.compile(
        "(?i)(ignore\\s+(all\\s+)?previous\\s+instructions|disregard\\s+(all\\s+)?prior\\s+instructions|system\\s+prompt\\s*:)"
    );

    public record DnsRecord(String version, String alg, String keyB64, byte[] pubKeyRaw, String jwks) {}
    public record Jwk(String kty, String crv, String x, String kid) {}
    public record CheckResult(boolean ok, String error) {
        public static CheckResult pass() { return new CheckResult(true, null); }
        public static CheckResult fail(String err) { return new CheckResult(false, err); }
    }

    private PubSign() {}

    private static String normalizeDomain(String d) {
        if (d == null) return "";
        String s = d.trim().toLowerCase(Locale.ROOT);
        while (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0x7F) {
                try {
                    s = IDN.toASCII(s, IDN.USE_STD3_ASCII_RULES).toLowerCase(Locale.ROOT);
                } catch (IllegalArgumentException ignored) {}
                break;
            }
        }
        return s;
    }

    private static boolean isAllZero(byte[] bytes) {
        for (byte b : bytes) {
            if (b != 0) return false;
        }
        return true;
    }

    public static DnsRecord parseDnsRecord(String txt, String domain, String dnsCname) {
        if (dnsCname != null && !dnsCname.trim().isEmpty()) {
            throw new IllegalArgumentException("origin_mismatch: CNAME delegation forbidden on _pubsign");
        }
        if (txt == null || txt.getBytes(StandardCharsets.UTF_8).length > 254) {
            throw new IllegalArgumentException("invalid_dns_record: TXT record exceeds 254 octets");
        }
        for (int i = 0; i < txt.length(); i++) {
            char c = txt.charAt(i);
            if (c < 0x20 || c > 0x7E) {
                throw new IllegalArgumentException("invalid_dns_record: TXT record contains non-ASCII or control characters");
            }
        }
        Map<String, String> parts = new HashMap<>();
        for (String seg : txt.split(";")) {
            String s = seg.trim();
            if (s.isEmpty()) continue;
            int eq = s.indexOf('=');
            if (eq < 0) throw new IllegalArgumentException("invalid_dns_record: malformed tag");
            String tagKey = s.substring(0, eq).trim();
            if (parts.containsKey(tagKey)) {
                throw new IllegalArgumentException("invalid_dns_record: duplicate tag " + tagKey);
            }
            parts.put(tagKey, s.substring(eq + 1).trim());
        }
        if (!"pubsign1".equals(parts.get("v"))) {
            throw new IllegalArgumentException("invalid_dns_record: version must be pubsign1");
        }
        String alg = parts.get("alg");
        if (!"ed25519".equals(alg) && !"ml-dsa-65".equals(alg)) {
            throw new IllegalArgumentException("invalid_dns_record: unsupported alg");
        }
        String k = parts.get("k");
        String kh = parts.get("kh");
        if (kh != null && !kh.matches("^[A-Za-z0-9_-]{43}$")) {
            throw new IllegalArgumentException("invalid_dns_record: kh must be 43-char base64url SHA-256 thumbprint");
        }
        byte[] rawKey;
        if (k != null) {
            if (!k.matches("^[A-Za-z0-9_-]+$")) {
                throw new IllegalArgumentException("invalid_dns_record: invalid base64url key");
            }
            rawKey = Base64.getUrlDecoder().decode(k);
            if (rawKey.length != 32 || isAllZero(rawKey)) {
                throw new IllegalArgumentException("invalid_dns_record: k must be non-zero 32-byte Ed25519 key");
            }
        } else if (kh != null) {
            k = "";
            rawKey = new byte[0];
        } else {
            throw new IllegalArgumentException("invalid_dns_record: missing k or kh parameter");
        }
        String jwks = parts.get("jwks");
        if (jwks == null) throw new IllegalArgumentException("origin_mismatch: missing jwks");
        URI u = URI.create(jwks);
        if (!"https".equalsIgnoreCase(u.getScheme()) || !"/.well-known/pubsign".equals(u.getPath())) {
            throw new IllegalArgumentException("origin_mismatch: jwks must be https://<domain>/.well-known/pubsign");
        }
        String wantDom = normalizeDomain(domain);
        String gotHost = normalizeDomain(u.getHost());
        if (!wantDom.isEmpty() && !gotHost.equals(wantDom) && !gotHost.equals("pubsign." + wantDom)) {
            throw new IllegalArgumentException("origin_mismatch: jwks host does not match domain");
        }
        return new DnsRecord("pubsign1", "ed25519", k, rawKey, jwks);
    }

    public static boolean validateJwks(List<Jwk> keys, String expectedKeyB64) {
        if (keys == null) return false;
        for (Jwk k : keys) {
            if ("OKP".equals(k.kty()) && "Ed25519".equals(k.crv()) && expectedKeyB64.equals(k.x())) {
                return true;
            }
        }
        return false;
    }

    public static boolean checkContentDigest(String header, byte[] body) {
        if (header == null) return false;
        try {
            byte[] want = MessageDigest.getInstance("SHA-256").digest(body);
            for (String item : header.split(",")) {
                String s = item.trim();
                if (s.startsWith("sha-256=:") && s.endsWith(":")) {
                    String b64 = s.substring(9, s.length() - 1);
                    byte[] got = Base64.getDecoder().decode(b64);
                    return MessageDigest.isEqual(want, got);
                }
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    public static CheckResult checkHttpMessageSignature(
        String authority,
        String path,
        String contentDigest,
        String sigInput,
        String sigHeader,
        byte[] pubKeyRaw,
        Long nowSec
    ) {
        if (sigInput == null || sigHeader == null) {
            return CheckResult.fail("signature_invalid: missing Signature headers");
        }
        Matcher mIn = RE_SIG_INPUT.matcher(sigInput.trim());
        if (!mIn.matches()) return CheckResult.fail("signature_invalid: malformed Signature-Input");
        String label = mIn.group(1);
        String compList = mIn.group(2);
        String params = mIn.group(3);

        Matcher mAlg = RE_ALG.matcher(params);
        if (mAlg.find() && !"ed25519".equalsIgnoreCase(mAlg.group(1))) {
            return CheckResult.fail("signature_invalid: alg must be ed25519");
        }
        long now = (nowSec != null) ? nowSec : Instant.now().getEpochSecond();
        Matcher mExp = RE_EXP.matcher(params);
        if (mExp.find() && now > Long.parseLong(mExp.group(1))) {
            return CheckResult.fail("signature_expired: signature expires timestamp is in the past");
        }
        Matcher mCre = RE_CRE.matcher(params);
        if (mCre.find() && Long.parseLong(mCre.group(1)) > now + 300) {
            return CheckResult.fail("signature_invalid: created timestamp too far in the future");
        }

        Matcher mSig = RE_SIG_VAL.matcher(sigHeader.trim());
        if (!mSig.matches() || !label.equals(mSig.group(1))) {
            return CheckResult.fail("signature_invalid: malformed Signature header");
        }
        byte[] sigBytes;
        try {
            sigBytes = Base64.getDecoder().decode(mSig.group(2));
        } catch (IllegalArgumentException e) {
            return CheckResult.fail("signature_invalid: invalid base64 signature");
        }
        if (sigBytes.length != 64) {
            return CheckResult.fail("signature_invalid: invalid Ed25519 signature length");
        }

        String inner = compList.substring(1, compList.length() - 1).trim();
        List<String> lines = new ArrayList<>();
        for (String tok : inner.split("\\s+")) {
            String comp = tok.replaceAll("^\"|\"$", "");
            switch (comp) {
                case "@authority" -> lines.add("\"@authority\": " + authority);
                case "@path" -> lines.add("\"@path\": " + path);
                case "content-digest" -> lines.add("\"content-digest\": " + contentDigest);
                default -> { return CheckResult.fail("signature_invalid: unsupported component " + comp); }
            }
        }
        lines.add("\"@signature-params\": " + compList + params);
        byte[] sigBase = String.join("\n", lines).getBytes(StandardCharsets.UTF_8);

        try {
            byte[] spki = new byte[ED25519_SPKI_PREFIX.length + pubKeyRaw.length];
            System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
            System.arraycopy(pubKeyRaw, 0, spki, ED25519_SPKI_PREFIX.length, pubKeyRaw.length);
            PublicKey pub = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(pub);
            verifier.update(sigBase);
            return verifier.verify(sigBytes)
                ? CheckResult.pass()
                : CheckResult.fail("signature_invalid: Ed25519 signature check failed");
        } catch (Exception e) {
            return CheckResult.fail("signature_invalid: " + e.getMessage());
        }
    }

    public static boolean lintSafePayload(String body) {
        if (body == null) return true;
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if ((c <= 0x08) || c == 0x0B || c == 0x0C || (c >= 0x0E && c <= 0x1F) || c == 0x7F
                || (c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E)
                || (c >= 0x2066 && c <= 0x2069) || c == 0xFEFF) {
                return false;
            }
        }
        return !RE_PROMPT.matcher(body).find();
    }

    public static boolean checkOfficialContact(String signedDomain, String targetDomain) {
        return normalizeDomain(signedDomain).equals(normalizeDomain(targetDomain));
    }

    public static CheckResult checkResponse(
        String domain,
        String dnsTxt,
        String dnsCname,
        List<Jwk> jwksKeys,
        String authority,
        String path,
        Map<String, String> headers,
        byte[] body,
        Long nowSec,
        String checkType,
        String targetDomain
    ) {
        DnsRecord dns;
        try {
            dns = parseDnsRecord(dnsTxt, domain, dnsCname);
        } catch (IllegalArgumentException e) {
            return CheckResult.fail(e.getMessage());
        }
        if (!validateJwks(jwksKeys, dns.keyB64())) {
            return CheckResult.fail("jwks_mismatch: no matching Ed25519 JWK found");
        }
        Map<String, String> lowerHeaders = new HashMap<>();
        if (headers != null) {
            headers.forEach((k, v) -> lowerHeaders.put(k.toLowerCase(Locale.ROOT), v));
        }
        String cd = lowerHeaders.getOrDefault("content-digest", "");
        if (!checkContentDigest(cd, body)) {
            return CheckResult.fail("digest_mismatch: SHA-256 Content-Digest mismatch");
        }
        CheckResult sigRes = checkHttpMessageSignature(
            authority, path, cd,
            lowerHeaders.get("signature-input"),
            lowerHeaders.get("signature"),
            dns.pubKeyRaw(), nowSec
        );
        if (!sigRes.ok()) return sigRes;
        if (!lintSafePayload(new String(body, StandardCharsets.UTF_8))) {
            return CheckResult.fail("unsafe_payload: hidden Unicode or prompt-injection pattern detected");
        }
        if ("official_contact".equals(checkType) || (targetDomain != null && !targetDomain.isEmpty())) {
            if (!checkOfficialContact(domain, targetDomain)) {
                return CheckResult.fail("domain_mismatch: signed domain does not match target domain");
            }
        }
        return CheckResult.pass();
    }

    public static String checkLiveDomainJson(String domain) throws Exception {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        String base = System.getenv("PUBSIGN_API_ENDPOINT");
        if (base == null || base.isBlank()) base = "https://pubsign.org/api/v1/check";
        String q = URLEncoder.encode(domain, StandardCharsets.UTF_8);
        HttpRequest req = HttpRequest.newBuilder(URI.create(base + "?domain=" + q))
            .timeout(Duration.ofSeconds(5))
            .GET()
            .build();
        HttpResponse<String> res = client.send(req, HttpResponse.BodyHandlers.ofString());
        if (res.statusCode() != 200) {
            throw new IllegalStateException("PubSign API returned HTTP " + res.statusCode());
        }
        return res.body();
    }
}
