// SPDX-License-Identifier: LGPL-3.0-only
//
// Copyright (C) 2027 Corey Pennycuff
//
// This file is part of Ghoti.io Certificate.
//
// Ghoti.io Certificate is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License version 3 as
// published by the Free Software Foundation.
//
// Bouncy Castle as the reference for CMS AuthEnvelopedData with AES-CCM, which
// OpenSSL's cms command does not do. It is run from source by the java
// launcher, in the image of containers/bouncycastle, and shares no code with
// the library.
//
// It reads one command a line from standard input, the words separated by
// tabs, and answers each with a line: "ok", or "refused" and why. Anything
// else that goes wrong ends it with a nonzero status.
//
//   encrypt <bits> <content> <out> <params> <type> <recipient>
//   decrypt <message> <out> <key>
//
// <params> is "-" for Bouncy Castle's own, or the DER of CCMParameters in hex.
// <type> is "-" for id-data, or an object identifier, which is then also an
// authenticated attribute. <recipient> is one of
//   rsa <certificate> v15|sha1|sha256|v15-kid
//   agree <certificate> <scheme-oid>
//   kek <file> <identifier>
//   password <file>
//   kem <certificate>
// and <key> is one of
//   rsa|agree <private-key.pem> <certificate>
//   kek <file>
//   password <file>
//   kem <private-key.pem>

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AlgorithmParameters;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.HexFormat;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.asn1.cms.CMSAttributes;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.RSAESOAEPparams;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSAuthEnvelopedData;
import org.bouncycastle.cms.CMSAuthEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.PasswordRecipient;
import org.bouncycastle.cms.Recipient;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.SimpleAttributeTableGenerator;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKEKAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEKRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKEMEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKEMRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyAgreeAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyTransAuthEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JcePasswordEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JcePasswordRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.operator.OutputAEADEncryptor;
import org.bouncycastle.operator.jcajce.JceAsymmetricKeyWrapper;

public class BcCms {
  static final String BC = "BC";

  public static void main(String[] args) throws Exception {
    Security.addProvider(new BouncyCastleProvider());
    BufferedReader in = new BufferedReader(
        new InputStreamReader(System.in, StandardCharsets.UTF_8));
    String line;
    while ((line = in.readLine()) != null) {
      String[] w = line.split("\t");
      String answer = "ok";
      try {
        if (w[0].equals("encrypt")) {
          encrypt(w);
        } else {
          decrypt(w);
        }
      } catch (Exception e) {
        answer = "refused " + String.valueOf(e).replace('\n', ' ');
      }
      System.out.println(answer);
      System.out.flush();
    }
  }

  static byte[] bytes(String path) throws Exception {
    return Files.readAllBytes(Path.of(path));
  }

  static X509Certificate certificate(String path) throws Exception {
    return (X509Certificate) CertificateFactory.getInstance("X.509", BC)
        .generateCertificate(new java.io.ByteArrayInputStream(bytes(path)));
  }

  static PrivateKey privateKey(String path) throws Exception {
    try (PEMParser pem = new PEMParser(new FileReader(path))) {
      return new JcaPEMKeyConverter().setProvider(BC)
          .getPrivateKey((PrivateKeyInfo) pem.readObject());
    }
  }

  static char[] password(String path) throws Exception {
    return new String(bytes(path), StandardCharsets.UTF_8).toCharArray();
  }

  static ASN1ObjectIdentifier cipher(String bits) {
    return switch (bits) {
      case "128" -> CMSAlgorithm.AES128_CCM;
      case "192" -> CMSAlgorithm.AES192_CCM;
      case "256" -> CMSAlgorithm.AES256_CCM;
      default -> throw new IllegalArgumentException(bits);
    };
  }

  static void encrypt(String[] w) throws Exception {
    ASN1ObjectIdentifier oid = cipher(w[1]);
    CMSAuthEnvelopedDataGenerator generator =
        new CMSAuthEnvelopedDataGenerator();
    String kind = w[6];
    if (kind.equals("rsa")) {
      X509Certificate to = certificate(w[7]);
      if (w[8].equals("v15")) {
        generator.addRecipientInfoGenerator(
            new JceKeyTransRecipientInfoGenerator(to).setProvider(BC));
      } else if (w[8].equals("v15-kid")) {
        byte[] extension = to.getExtensionValue("2.5.29.14");
        byte[] id = ASN1OctetString.getInstance(
            ASN1OctetString.getInstance(extension).getOctets()).getOctets();
        generator.addRecipientInfoGenerator(
            new JceKeyTransRecipientInfoGenerator(id, to.getPublicKey())
                .setProvider(BC));
      } else {
        String digest = w[8].equals("sha1") ? "SHA-1" : "SHA-256";
        JceAsymmetricKeyWrapper wrapper = new JceAsymmetricKeyWrapper(
            new OAEPParameterSpec(digest, "MGF1",
                new MGF1ParameterSpec(digest), PSource.PSpecified.DEFAULT),
            to.getPublicKey());
        wrapper.setProvider(BC);
        generator.addRecipientInfoGenerator(
            new JceKeyTransRecipientInfoGenerator(to, wrapper)
                .setProvider(BC));
      }
    } else if (kind.equals("agree")) {
      X509Certificate to = certificate(w[7]);
      String algorithm = to.getPublicKey().getAlgorithm();
      KeyPairGenerator pairs;
      if (to.getPublicKey() instanceof ECPublicKey ec) {
        pairs = KeyPairGenerator.getInstance("EC", BC);
        pairs.initialize(ec.getParams());
      } else {
        pairs = KeyPairGenerator.getInstance(algorithm, BC);
      }
      KeyPair own = pairs.generateKeyPair();
      generator.addRecipientInfoGenerator(
          new JceKeyAgreeRecipientInfoGenerator(new ASN1ObjectIdentifier(w[8]),
              own.getPrivate(), own.getPublic(), CMSAlgorithm.AES256_WRAP)
              .addRecipient(to).setProvider(BC));
    } else if (kind.equals("kek")) {
      generator.addRecipientInfoGenerator(new JceKEKRecipientInfoGenerator(
          w[8].getBytes(StandardCharsets.UTF_8),
          new SecretKeySpec(bytes(w[7]), "AES")).setProvider(BC));
    } else if (kind.equals("password")) {
      JcePasswordRecipientInfoGenerator to =
          new JcePasswordRecipientInfoGenerator(CMSAlgorithm.AES256_CBC,
              password(w[7]));
      to.setProvider(BC);
      to.setPRF(PasswordRecipient.PRF.HMacSHA256)
          .setPasswordConversionScheme(PasswordRecipient.PKCS5_SCHEME2_UTF8)
          .setSaltAndIterationCount(new byte[16], 1000);
      generator.addRecipientInfoGenerator(to);
    } else if (kind.equals("kem")) {
      generator.addRecipientInfoGenerator(
          new JceKEMRecipientInfoGenerator(certificate(w[7]),
              CMSAlgorithm.AES256_WRAP)
              .setKDF(new AlgorithmIdentifier(
                  PKCSObjectIdentifiers.id_alg_hkdf_with_sha256))
              .setProvider(BC));
    } else {
      throw new IllegalArgumentException(kind);
    }

    JceCMSContentEncryptorBuilder builder =
        new JceCMSContentEncryptorBuilder(oid).setProvider(BC);
    if (!w[4].equals("-")) {
      AlgorithmParameters parameters =
          AlgorithmParameters.getInstance("CCM", BC);
      parameters.init(HexFormat.of().parseHex(w[4]));
      builder.setAlgorithmParameters(parameters);
    }
    CMSProcessableByteArray content;
    if (w[5].equals("-")) {
      content = new CMSProcessableByteArray(bytes(w[2]));
    } else {
      ASN1ObjectIdentifier type = new ASN1ObjectIdentifier(w[5]);
      content = new CMSProcessableByteArray(type, bytes(w[2]));
      generator.setAuthenticatedAttributeGenerator(
          new SimpleAttributeTableGenerator(new AttributeTable(
              new Attribute(CMSAttributes.contentType, new DERSet(type)))));
    }
    CMSAuthEnvelopedData made = generator.generate(content,
        (OutputAEADEncryptor) builder.build());
    Files.write(Path.of(w[3]), made.toASN1Structure().getEncoded("DER"));
  }

  static void decrypt(String[] w) throws Exception {
    CMSAuthEnvelopedData message = new CMSAuthEnvelopedData(bytes(w[1]));
    RecipientInformation to =
        message.getRecipientInfos().getRecipients().iterator().next();
    Recipient with;
    String kind = w[3];
    if (kind.equals("rsa")) {
      with = new JceKeyTransAuthEnvelopedRecipient(privateKey(w[4]))
          .setProvider(BC);
    } else if (kind.equals("agree")) {
      with = new JceKeyAgreeAuthEnvelopedRecipient(privateKey(w[4]))
          .setProvider(BC);
    } else if (kind.equals("kek")) {
      with = new JceKEKAuthEnvelopedRecipient(
          new SecretKeySpec(bytes(w[4]), "AES")).setProvider(BC);
    } else if (kind.equals("password")) {
      with = new JcePasswordEnvelopedRecipient(password(w[4]))
          .setPasswordConversionScheme(PasswordRecipient.PKCS5_SCHEME2_UTF8)
          .setProvider(BC);
    } else if (kind.equals("kem")) {
      with = new JceKEMEnvelopedRecipient(privateKey(w[4])).setProvider(BC);
    } else {
      throw new IllegalArgumentException(kind);
    }
    Files.write(Path.of(w[2]), to.getContent(with));
  }
}
