// Certificate key identifier
String kid = 'keyIdentifier';

// Secret store endpoint (replce lwt with your own namespace if you use your own namespace)
String endpoint = URL.getOrgDomainUrl().toExternalForm() + '/services/apexrest/certstore/api';

// Execute rest call to create a new certificate and matching key pair
HttpResponse getInsertCertificateResponse = setupAndExecuteSfdcRestCall(
    endpoint,
    'PATCH',
    JSON.Serialize(new Map<String,Object>{
        'kid'     => kid,
        'cert'    => '[CERT_VAL]',
        'pubKey'  => '[PUB_KEY_VAL]',
        'privKey' => '[PRIV_KEY_VAL]'
    })
);

// Output for success
System.debug(getInsertCertificateResponse.getBody());

// Execute rest call to retrieve the new certificate and matching key pair
HttpResponse getFetchCertificateResponse = setupAndExecuteSfdcRestCall(
    endpoint,
    'POST', 
    JSON.Serialize(new Map<String,Object>{
        'kid' => kid
    })
);

// Output for success
System.debug(getFetchCertificateResponse.getBody());

// Fetch the encryption key to validate the output later
String encryptionKey = certstore.Encryption.getApiEncryptionKey();


// Just output the response on success as a JSON object
Map<String, Object> successObjectMap = (Map<String, Object>) JSON.deserializeUntyped(getFetchCertificateResponse.getBody());

// Get the data parameters
Map<String, Object> dataMap = (Map<String, Object>) successObjectMap.get('data');

// Output the decrypted values
System.debug(decryptValue((String) dataMap.get('cert'   )));
System.debug(decryptValue((String) dataMap.get('pubKey' )));
System.debug(decryptValue((String) dataMap.get('privKey')));


/**
 * Method to call a Salesforce Rest API
 */
HttpResponse setupAndExecuteSfdcRestCall(String endpoint, String method, String body){
    
    // Setup the base HttpRequest object
    HttpRequest httpRequest = new HttpRequest();
    httpRequest.setEndpoint( endpoint);
    httpRequest.setMethod(method);
    httpRequest.setBody(body);
    
    // set the required headers
    httpRequest.setHeader('Content-Type', 'application/json;charset=UTF-8');
    httpRequest.setHeader('Authorization','Bearer ' + userInfo.getSessionId());
    
    // Execute request and return the response object
    return new Http().send(httpRequest);
}


/**
 * Example of how to decrypt the data if the encryption key is known
 */
String decryptValue(String value){     
    return Crypto.decryptWithManagedIV(
            'AES256',
            EncodingUtil.base64Decode(encryptionKey),
            EncodingUtil.base64Decode(value)
        ).toString();
}