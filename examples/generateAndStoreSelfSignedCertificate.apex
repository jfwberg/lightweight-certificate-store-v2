/**
 * @description Example that calls out to a self signed certificate generation API
 *              Stores the certificate and validates the public and private key
 * @note        Create remote site setting for https://prod.pineapple.tools 
 */

// Create a key identifier (certificate name)
String kid = UUID.randomUUID().toString();

// Execute API call to fetch a certificate and 
HttpRequest req = new HttpRequest();
req.setMethod('POST');
req.setEndpoint('https://prod.pineapple.tools/api/certificate');
req.setHeader('Content-Type', 'application/json');
req.setBody(JSON.serialize(new Map<String,Object>{
    'name'      => kid,
    'keySize'   => 2048,
    'algorithm' => 'sha256',
    'days'      => 365,
    'country'   => 'UK',
    'state'     => 'City of London',
    'city'      => 'London',
    'orgName'   => UserInfo.getOrganizationName(),
    'orgUnit'   => UserInfo.getOrganizationId(),
    'email'     => UserInfo.getUserEmail()
}));

// Parse the API response into a map
Map<String,Object> responseMap = (Map<String,Object>)JSON.deserializeUntyped(new Http().send(req).getBody());

// Extract the X.509 formatted Certificate, Public Key and Private Key 
String x509Cert    = EncodingUtil.base64Decode((String) responseMap.get('cert'   )).toString();
String x509PubKey  = EncodingUtil.base64Decode((String) responseMap.get('pubKey' )).toString();
String x509PrivKey = EncodingUtil.base64Decode((String) responseMap.get('privKey')).toString();

// Create a new certificate in the SecretStore table
certstore.Secret.setCertificate(
    'SelfSignedCertificateFromApi',
    x509Cert,
    x509PubKey,
    x509PrivKey,
    true // Validate the certificate key pair is valid or throw an exception
);

// Fetch the certificate from the certificate store for testing
certstore.Certificate certificate = certstore.Secret.getCertificate('SelfSignedCertificateFromApi');

System.debug('----------   PLAIN TEXT   ----------');
System.debug(certificate.getPlainTextPublicKey().length());
System.debug(certificate.getPlainTextPrivateKey().length());
System.debug(certificate.getPlainTextCertificate().length());

System.debug('---------- ENCRYPTED TEXT ----------');
System.debug(certificate.getApiEncryptedPublicKey().length());
System.debug(certificate.getApiEncryptedPrivateKey().length());
System.debug(certificate.getApiEncryptedCertificate().length());

System.debug('---------- SANITIZED TEXT ----------');
System.debug(certificate.getApexSanitizedPublicKey().length());
System.debug(certificate.getApexSanitizedPrivateKey().length());
System.debug(certificate.getApexSanitizedCertificate().length());

System.debug('----------    VALIDATE    ----------');
System.debug(certificate.validate());