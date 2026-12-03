class Signer {
  void run() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    Signature s = Signature.getInstance("SHA256withECDSA");
    KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
  }
}
