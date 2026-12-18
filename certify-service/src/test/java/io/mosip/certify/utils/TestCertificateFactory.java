package io.mosip.certify.utils;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Base64;
import java.util.Date;

public final class TestCertificateFactory {

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    private TestCertificateFactory() {
    }

    public static String rsaPem(String dn, LocalDateTime notBeforeAt, LocalDateTime notAfterAt) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        X500Name subject = new X500Name(dn);
        Date notBefore = Date.from(notBeforeAt.atZone(ZoneId.systemDefault()).toInstant());
        Date notAfter = Date.from(notAfterAt.atZone(ZoneId.systemDefault()).toInstant());
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME).build(kp.getPrivate());
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(subject,
                new BigInteger(64, new SecureRandom()), notBefore, notAfter, subject,
                SubjectPublicKeyInfo.getInstance(kp.getPublic().getEncoded()));
        X509CertificateHolder holder = builder.build(signer);
        X509Certificate cert = new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME).getCertificate(holder);

        String body = Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(cert.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + body + "\n-----END CERTIFICATE-----\n";
    }

    public static String rsaPemValidUntil(LocalDateTime notAfter) throws Exception {
        return rsaPem("CN=test-signer", LocalDateTime.now().minusMinutes(1), notAfter);
    }

    public static String thumbprintOf(String pem) throws Exception {
        return X509CertificateUtil.x5tS256(X509CertificateUtil.parse(pem));
    }
}