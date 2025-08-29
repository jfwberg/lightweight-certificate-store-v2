// Get a certificate object
certstore.Certificate cert = certstore.Secret.getCertificate('ApexTestCert');

Blob signature = Crypto.sign(
   'RSA-SHA256',
    Blob.valueOf('DATA'),
    EncodingUtil.base64Decode(cert.getApexSanitizedPrivateKey())
);

Boolean verified = Crypto.verify(
    'RSA-SHA256',  
    Blob.valueOf('DATA'),
    signature,
    EncodingUtil.base64Decode(cert.getApexSanitizedPublicKey())
);

Assert.areEqual(true,verified);