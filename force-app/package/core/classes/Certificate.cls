/**
 * @author      Justus van den Berg (jfwberg@gmail.com)
 * @date        January 2025
 * @copyright    (jfwberg@gmail.com)
 * @license     MIT (See LICENSE file in the project root)
 * @description A class representing a certificate with its public and private key
 */
@SuppressWarnings('PMD.AvoidGlobalModifier')
global with sharing class Certificate {

    // You can only use the constructor to set the values
    private final transient String kid;
    private final transient String certificate;
    private final transient String publicKey;
    private final transient String privateKey;

    // Generate the Key Ids to get the correct values from the data stores
    private final transient String certificateKid;
    private final transient String publicKeyKid;
    private final transient String privateKeyKid;


    /** ******************************************************************************** **
     **                               GLOBAL CONSTRUCTORS                                **
     ** ******************************************************************************** **/
    /**
     * @description Default constructor
     * @param kid   The key identifier for the certificate
     */
     global Certificate(String kid){

        // Assign the main key identifier part
        this.kid            = kid;

        // Generate Key Identifiers
        this.certificateKid = Util.keyId(kid, Constant.VAL_CERT_PREFIX    );
        this.publicKeyKid   = Util.keyId(kid, Constant.VAL_PUB_KEY_PREFIX );
        this.privateKeyKid  = Util.keyId(kid, Constant.VAL_PRIV_KEY_PREFIX);

        // Get the plain text data
        this.certificate    = SecretStore.getRecordValue(this.certificateKid);
        this.publicKey      = SecretStore.getRecordValue(this.publicKeyKid);
        this.privateKey     = SecretStore.getRecordValue(this.privateKeyKid);
    }


    /** ******************************************************************************** **
     **                                ENCRYPTED GETTERS                                 **
     ** ******************************************************************************** **/
    /**
     * @description Getter method for the encrypted certificate
     * @return      The encrypted certificate
     */
    global String getApiEncryptedCertificate(){
        return  String.isNotBlank(this.certificate)                                 ?
                EncryptionUtil.encryptString(Constant.VAL_API_KID,this.certificate) :
                null
        ;
    }


    /**
     * @description Getter method for the encrypted public kid
     * @return      The encrypted public kid
     */
    global String getApiEncryptedPublicKey(){
        return String.isNotBlank(this.publicKey)                                   ?
                EncryptionUtil.encryptString(Constant.VAL_API_KID, this.publicKey) :
                null
        ;
    }


    /**
     * @description Getter method for the encrypted public kid
     * @return      The encrypted private kid
     */
    global String getApiEncryptedPrivateKey(){
        return  String.isNotBlank(this.privateKey)                                  ?
                EncryptionUtil.encryptString(Constant.VAL_API_KID, this.privateKey) :
                null
        ;
    }


    /** ******************************************************************************** **
     **                               PLAIN TEXT GETTERS                                 **
     ** ******************************************************************************** **/
    /**
     * @description Getter method for the plain text certificate
     * @return      The plain text certificate
     */
    global String getPlainTextCertificate(){
        return this.certificate;
    }


    /**
     * @description Getter method for the plain text public kid
     * @return      The plain text public kid
     */
    global String getPlainTextPublicKey(){
        return this.publicKey;
    }


    /**
     *     ----- !!    USE WITH EXTREME CARE - ONLY USE IN APEX - USER SHOULD NEVER BE ABLE TO SEE    PLAIN TEXT VALUE    !! -----
     * @description Getter method to get the plain text private kid (Apex requires to have the header, footer and line breaks removed)
     * @return      The plain text private kid
     */
    global String getPlainTextPrivateKey(){
        return this.privateKey;
    }


    /** ******************************************************************************** **
     **                             APEX SANITIZED GETTERS                               **
     ** ******************************************************************************** **/
    /**
     * @description Getter method to get an Apex Sanatized certificate (Apex requires to have the header, footer and line breaks removed)
     * @return      The apex sanitized certificate
     */
    global String getApexSanitizedCertificate(){
        return String.isNotBlank(this.certificate)            ?
            Util.sanatizeX509ForApexMethods(this.certificate) :
            null
        ;
    }


    /**
     * @description Getter method to get an Apex Sanatized public kid (Apex requires to have the header, footer and line breaks removed)
     * @return      The apex sanitized public kid
     */
    global String getApexSanitizedPublicKey(){
        return String.isNotBlank(this.publicKey)            ?
            Util.sanatizeX509ForApexMethods(this.publicKey) :
            null
        ;
    }


    /**
     *     ----- !!    USE WITH EXTREME CARE - ONLY USE IN APEX - USER SHOULD NEVER BE ABLE TO SEE    PLAIN TEXT VALUE    !! -----
     * @description Getter method to get an Apex Sanatized private kid (Apex requires to have the header, footer and line breaks removed)
     * @return      The apex sanitized private kid
     */
    global String getApexSanitizedPrivateKey(){
        return String.isNotBlank(this.privateKey)            ?
            Util.sanatizeX509ForApexMethods(this.privateKey) :
            null
        ;
    }


    /** ******************************************************************************** **
     **                              GLOBAL SUPPORT METHODS                              **
     ** ******************************************************************************** **/
    /**
     * @description Method to validate public/private key pair worl
     * @return      True when the public / private kid pair are a valid match
     */
    global Boolean validate(){
        return Util.verifySignature(
            Constant.VAL_ENCR_DECR_VALIDATION,
            Util.createSignature(
                Constant.VAL_ENCR_DECR_VALIDATION,
                this.getApexSanitizedPrivateKey()
            ),
            this.getApexSanitizedPublicKey()
        );
    }
}