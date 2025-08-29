/**
 * Example on storing a certificate with the full public key / private key and certificate
 * Example certificates are stored as a static resource
 */
String key     = 'ApexTestCert';
String cert    = getStaticResourceBody('CertStore_Apex_Test_Class_Cert'   );
String pubKey  = getStaticResourceBody('CertStore_Apex_Test_Class_PubKey' );
String privKey = getStaticResourceBody('CertStore_Apex_Test_Class_PrivKey');

// Insert the certificate
certstore.Secret.setCertificate(
    key,
    cert,
    pubKey,
    privKey,
    true    // Validate the public/private key pair is formatted correctly (OPTIONAL)
);

// Fetch the certificate data from the certiciate store
certstore.Certificate certificate = certstore.Secret.getCertificate(key);

// Validate the public /private key pair technically they dont have to match and the public key / private key are 
// not mandatory.But most use cases will require the actual private key rather the certificate
Assert.areEqual(true, certificate.validate());

// Get the data (!! NEVER OUTPUT THE PRIVATE KEY !!)
System.debug(certificate.getPlainTextCertificate().substring(0,90) + '... etc.');
System.debug(certificate.getPlainTextPublicKey()  .substring(0,90) + '... etc.');
System.debug(certificate.getPlainTextPrivateKey() .substring(0,90) + '... etc.'); // <-- Only ever use in Apex, Never debug or expose in any way a human can see it

// Example where only the private key is stored
certstore.Secret.setCertificate(
    'PrivateKeyOnly',
    null,
    null,
    privKey
);

// Fetch the certificate data from the certiciate store
certstore.Certificate privKeyOnlyCert = certstore.Secret.getCertificate('PrivateKeyOnly');

// Validation will now fail as there is no public key to test with
Assert.areEqual(false, privKeyOnlyCert.validate());

// Get the data (!! NEVER OUTPUT THE PRIVATE KEY !!)
System.debug(privKeyOnlyCert.getPlainTextCertificate()); // Null
System.debug(privKeyOnlyCert.getPlainTextPublicKey());   // Null
System.debug(privKeyOnlyCert.getPlainTextPrivateKey().substring(0,90)    + '... etc.'); // <-- Only ever use in Apex, Never debug or expose in any way a human can see it

/**
 * HANDLE certstore.Secret.InvalidKeyPairException
 * This exception is thrown when a key/pair is invalid and a validation is happening on insert
 */
try{
    certstore.Secret.setCertificate(
        'testCert',
        'a',
        'b',
        'c',
        true // Validate certificate upon insertion
    );
    
}catch(certstore.GenericException e){
    // Handle this type of exception however you like
    System.debug('Standard error message:' + e.getMessage());
}

private static final String STATIC_RESOURCE_ERROR = 'No static resource with the name "{0}" found in the metadata';

private static String getStaticResourceBody(String staticResourceName){
    try{
        return ([SELECT Body FROM StaticResource WHERE Name = :staticResourceName LIMIT 1].Body).toString();
    }catch(System.QueryException e){
        throw new StaticResourceException(String.format(STATIC_RESOURCE_ERROR, new String[]{staticResourceName}));
    }
}

private class StaticResourceException extends Exception{}
