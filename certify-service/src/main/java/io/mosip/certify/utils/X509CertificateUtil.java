package io.mosip.certify.utils;

import com.nimbusds.jose.util.Base64URL;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;

public final class X509CertificateUtil {

    private X509CertificateUtil() {
    }

    public static X509Certificate parse(String pem) throws Exception {
        String cleanPem = pem
                .replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replaceAll("\\s", "");

        byte[] certBytes = Base64.getDecoder().decode(cleanPem);
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certBytes));
    }

    /** RFC 9360 x5t#S256: base64url of the SHA-256 of the DER certificate. */
    public static String x5tS256(X509Certificate cert) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] digest = md.digest(cert.getEncoded());
        return Base64URL.encode(digest).toString();
    }
}