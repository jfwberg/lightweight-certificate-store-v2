# Lightweight - Certificate Store v2
## Introduction
This is a solution for securely storing X509 formatted SSL certificates together with their public and private key on the Salesforce platform in a protected custom setting.

**!! Note that this utility needs to be installed as a *MANAGED* package for the protected custom setting to be effective !!**

It's core function is to store private keys securely and have the certificate, public and private keys accessible from APEX ONLY.

Keys are stored encrypted and are bound to the org. This solution allows for certificates to be fully managed by an (automated) system without user intervention.

## Important
Security is no easy subject, before implementing anything security related solution, always seek advice from a certified Security Expert and/or certified implementation partner before implementing something you read on the internet.

**!! Use at your own Risk !!**

## Blog
[Building A Custom SSL Certificate Store On the Salesforce Platform](https://medium.com/@justusvandenberg/building-a-custom-ssl-certificate-store-on-the-salesforce-platform-5e678c126cc9)

## Package Info
|   |   |   |   |
|---|---|---|---|
|Package Name|**Lightweight - Certificate Store v2**||
|Package Version|2.0.1-5||
|Last updated date|Aug 29, 2025||
|Managed Package | <ul><li> `sf package install --wait 30 --security-type AllUsers --package 04tP3000001PufxIAC`</li><li>`/packaging/installPackage.apexp?p0=04tP3000001PufxIAC`</li></ul> | [Install in Production](https://login.salesforce.com/packaging/installPackage.apexp?p0=04tP3000001PufxIAC) | [Install in Sandbox](https://test.salesforce.com/packaging/installPackage.apexp?mgd=true&p0=04tP3000001PufxIAC)|

## Dependencies
The following package(s) need to be installed before installing the main package in the order as below.
|   |   |   |   |
|---|---|---|---|
|Package Name|**Lightweight - Apex Unit Test Util v2**||
|Package Version|2.5.0-1||
|Last updated date|Nov 5, 2024||
|Managed Package | <ul><li> `sf package install --wait 30 --security-type AllUsers --package 04tP3000000rUmLIAU`</li><li>`/packaging/installPackage.apexp?p0=04tP3000000rUmLIAU`</li></ul> | [Install in Production](https://login.salesforce.com/packaging/installPackage.apexp?p0=04tP3000000rUmLIAU) | [Install in Sandbox](https://test.salesforce.com/packaging/installPackage.apexp?mgd=true&p0=04tP3000000rUmLIAU)|


## When would I use this utility?
**!! Always use the Salesforce native Certificate store when you can !!**

There are situations where you want to store certificates with their public and private key on platform and do and not want to use the Salesforce Java Key Store solution:
- You need more than 50 Certificates
- The Certificate's lifecycle is fully managed by an (external) automated system through a web service without human intervention
- Certificates are created by (system) users that do not have or are not allowed access to the setup UI
- Certificates change very regularly; For instance when you have a lot of test environments connected to a single system
- Certificates should never be automatically copied to a sandbox and bound to a specific org. So even if they are copied to a different (sandbox) org, they are encrypted and useless.
- Certificates should not be (mass) exportable and only availible through Apex and not through the tooling API
- Full certificate data should be availible in Apex in a simple manner, currently the certificate data is only availible through the Tooling API or Metadata API.

## FAQ
- Is the Salesforce Certificate Key Store not Secure?!!

    The Salesforce key store is perfectly secure when used properly: If you created CA-Signed certificates in Salesforce and a upload a signed certificate signing request (CSR) and set the "private key exportable" checkbox to false you have no private key exposure.

    But... If you refresh a sandbox and your certificates are copied over, you are able to use the certificate's private key to sign data with a production private key in a non production, potentially non monitored, environment. This could pose a security risk especially if you work with 3rd parties that work on sandboxes.

- The follow up question is: *"But I can just write some Apex Code and get the private key out, doesn't that make this solution less secure?"*

    This is correct and is a risk trade off you have to consider. The fact you purposely have to write code to get a secret out of a system is (often) a clear indicator of malicious intent.
    Having a production keystore that is copied to a (developer) sandbox that is not monitored through Salesforce Shield Event Monitoring, does not give any visibility of this type data breach happening, so it is a trade-off.

    Keep in mind that at one point somewhere in code a private key is used and malicious code can be written to extract it.
    (Automated) code scans in a CI/CD pipeline that check for export methods and peer code reviews should prevent this type of code making it to production.
    
    By using an automated system through the API or setting the private key from a secure machine directly into the store, will decrease the potential for human error as it prevents users leaving key store related creation files on their desktops for example.

    It is all about trade-offs and to minimize human error and it's up to your security team to weight off what is more important. There is always a mix and match option and keep in mind, this tool is only for a few niche use-cases.

- If I only want to store the certificate and public key values, would it not be better to use a custom object?

    Yes, that would save custom setting space and a little bit of CPU time as well. Storing these in a static resource would also be an option.

    This store is meant mainly for private keys and ease of use of having the certificate data without the need of the tooling API.

- How can I use these certificates?

    You can only use these certificates from custom Apex code. This means for use with Named Credentials you will need to write a custom Auth Provider and for Single Sign on a custom SAML implementation. So agian, think wisely about the trade-offs.

## Roles / Permission Set
ROLES
- **Certificate Store API**:   Read/Upsert/Delete certificates 
- **Certificate Store User**:  Read Only Access to all certificates
- **Certificate Store Admin**: Read/Upsert/Delete certificates and Set API Encryption Key

## Examples
See the [examples](examples) folder for full code examples

## Secret Methods
``` java
// Method signature for upserting a certificate
void certstore.Secret.setCertificate(String kid, String cert, String pubKey, String privKey, Boolean validate);

// Method signature for reading a certificate
certstore.Certificate cert =  certstore.Secret.getCertificate(String key);

// Method signature to delete a certificate
void certstore.Secret.DeleteCertificate(String kid);

```

## certstore.Certificate methods
``` java
// Get a certificate object
certstore.Certificate cert = certstore.Secret.getCertificate('testCert');

// Methods to fetch the encrypted data from the certstore.Certificate object
String data = cert.getApiEncryptedCertificate();
String data = cert.getApiEncryptedPublicKey();
String data = cert.getApiEncryptedPrivateKey();

// Methods to fetch the plain text data from the certstore.Certificate object
String data = cert.getPlainTextCertificate();
String data = cert.getPlainTextPublicKey();
String data = cert.getPlainTextPrivateKey();

// Methods to fetch the plain text, sanitized for apex usage data from the certstore.Certificate object
String data = cert.getApexSanitizedCertificate();
String data = cert.getApexSanatizedPublicKey();
String data = cert.getApexSanatizedPrivateKey();

// Method to validate if the public/private key pair is valid. This requires for both the public and private key to be stored
Boolean isValid = cert.validate();
```

## API Encryption Key Methods
``` java
// You only need this is you want to generate an encryption key and know the encryption key
// this is only if you expose a certificate through the API, otherise it should probably never be required
String certstore.Secret.resetApiEncryptionKey();

// Method to set the encryption key, this is only required if you want to set an encryption key yourself
// Otherwise the key will be automatically generated and unknown to anyone (what is the prefered option)
String certstore.Secret.setApiEncryptionKey.(String encryptionKey);

// Method to get the encryption key, use this so external applications can use this key to decrypt data in
// from this data store !! This is super secret, so treat the encryption key with caution !!
String certstore.Secret.getApiEncryptionKey.(String encryptionKey);

// You probably never need this, but you can invalidate and DELETE ALL DATA by deleting the encryption key
// Use with caution as any stored in the certificate store is NOT recoverable
void certstore.Secret.deleteApiEncryptionKey();
```

## Web Service Endpoints
### Create a certificate with key details
Create a certificate using this endpoint
```
Endpoint:    [MY_DOMAIN_URL]/services/apexrest/certstore/api
HTTP Method: PATCH
```
```json
{
    "kid"     : "key_identifier",
    "cert"    : "[CERT_VAL]",
    "pubKey"  : "[PUB_KEY_VAL]",
    "privKey" : "[PRIV_KEY_VAL]"
}
```

### Fetch encrypted certificate and key details
This method will return the encrypted certificate, public key and private key. Note that your have to decrypt the values at the receiving end with the encryption key you can get using the `Encryption.setApiEncryptionKey()` and `Encryption.getApiEncryptionKey` methods.
```
Endpoint:    [MY_DOMAIN_URL]/services/apexrest/certstore/api
HTTP Method: POST
```
```json
{
    "kid" : "key_identifier"
}
```

### Delete a certificate through the API
You can delete a certificate simpy by putting all the values to null for a key identifier
```
Endpoint:    [MY_DOMAIN_URL]/services/apexrest/certstore/api
HTTP Method: PATCH
```
```json
{
    "kid"     : "key_identifier",
    "cert"    : null,
    "pubKey"  : null,
    "privKey" : null
}
```