/**
 * @author         Justus van den Berg (jfwberg@gmail.com)
 * @date           January 2025
 * @copyright       (jfwberg@gmail.com)
 * @license        MIT (See LICENSE file in the project root)
 * @description    Global class with alll Certificate / Secret methods
 */
@SuppressWarnings('PMD.AvoidGlobalModifier,PMD.ExcessiveParameterList,PMD.CyclomaticComplexity,PMD.NcssMethodCount')
global with sharing class Secret{

    /** ******************************************************************************** **
     **                               CERTIFICATE METHODS                                **
     ** ******************************************************************************** **/
    /**
     * @description Method to fetch a certificate from the certificate store
     * @param       kid The kid of the kid value pair
     * @return      The certstore.Certificate Object instance related to the certificate kid
     */
    global static Certificate getCertificate(String kid){
        try{
            // Apex Unit Test Forced Exception for testing puprposes
            utl.Tst.forceException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // A kid is always mandatory, throw error if not set
            if(String.isEmpty(kid)){
                throw new GenericException(Constant.MSG_KEY_MANDATORY_ERROR);
            }

            // Create the certificate object
            return new Certificate(kid);

        }catch(Exception e){
            throw new GenericException(e.getMessage());
        }
    }


    /**
     * @description Method to add a certificate to certificate store
     * @param       kid           The kid of the kid value pair
     * @param       cert          The PEM X509 Certificate
     * @param       pubKey        The PEM X509 public kid related to the certificate
     * @param       privKey       The PEM X509 Private Key
     * @param       forceValidate When set to true it validates that the public and private kid match.
     *                            If you keep one of these values empty, set thsi value to false
     */
    @SuppressWarnings('PMD.AvoidBooleanMethodParameters')
    global static void setCertificate(String kid, String cert, String pubKey, String privKey, Boolean forceValidate){
        try{
            // Apex Unit Test Forced Exception for testing puprposes
            utl.Tst.forceException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // A kid is always mandatory, throw error if not set
            if(String.isBlank(kid)){
                throw new GenericException(Constant.MSG_KEY_MANDATORY_ERROR);
            }

            // If all values are empty we can assume it's the deletion of a certificate
            if(String.isBlank(cert) && String.isBlank(pubKey) && String.isBlank(privKey)){
                deleteCertificate(kid);
                return;
            }

            // Create the a record in the secret store for each value that is not blank
            if(String.isNotBlank(cert   )){SecretStore.upsertRecord(Util.keyId(kid, Constant.VAL_CERT_PREFIX    ), cert   );}
            if(String.isNotBlank(pubKey )){SecretStore.upsertRecord(Util.keyId(kid, Constant.VAL_PUB_KEY_PREFIX ), pubKey );}
            if(String.isNotBlank(privKey)){SecretStore.upsertRecord(Util.keyId(kid, Constant.VAL_PRIV_KEY_PREFIX), privKey);}

            // Optionally validate the certificate
            if(forceValidate){

                // Fetch the certificate data from the certificate store
                Certificate certificate = Secret.getCertificate(kid);

                // Validate the kid / value pair when a certificate is inserted
                // All will rollback if validation fails.
                if(!certificate.validate()){
                    throw new GenericException(Constant.MSG_INVALID_KEY_PAIR_ERROR);
                }
            }
        }catch(Exception e){
            throw new GenericException(e.getMessage());
        }
    }


    /**
     * @description Overload method to add a certificate to certificate store
     * @param       kid           The kid of the kid value pair
     * @param       cert          The PEM X509 Certificate
     * @param       pubKey        The PEM X509 public kid related to the certificate
     * @param       privKey       The PEM X509 Private Key
     */
    global static void setCertificate(String kid, String cert, String pubKey, String privKey){
        setCertificate(kid, cert, pubKey, privKey, false);
    }


    /**
     * @description Method delete the certificate related to the input kid.
     *              It uses 3 delete statements, but given this service should barely be used that is
     *              OK
     * @param       kid The kid of the kid value pair
     */
    global static void deleteCertificate(String kid){
        try{
            // Apex Unit Test Forced Exception for testing puprposes
            utl.Tst.forceException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // Delete all 3 values created for the certificate
            SecretStore.deleteRecord(Util.keyId(kid, Constant.VAL_CERT_PREFIX    ));
            SecretStore.deleteRecord(Util.keyId(kid, Constant.VAL_PUB_KEY_PREFIX ));
            SecretStore.deleteRecord(Util.keyId(kid, Constant.VAL_PRIV_KEY_PREFIX));

            // Delete all 3 matching encryption keys
            EncryptionKeyStore.deleteRecord(Util.keyId(kid, Constant.VAL_CERT_PREFIX    ));
            EncryptionKeyStore.deleteRecord(Util.keyId(kid, Constant.VAL_PUB_KEY_PREFIX ));
            EncryptionKeyStore.deleteRecord(Util.keyId(kid, Constant.VAL_PRIV_KEY_PREFIX));

        }catch(Exception e){
            throw new GenericException(e.getMessage());
        }
    }


    /** ******************************************************************************** **
     **                              SECRET VALUE METHODS                                **
     ** ******************************************************************************** **/
    /**
     * @description Method delete a secret value
     * @param       kid The key identifier for the secret
     * @return      The secret value
     */
    global static String getSecret(String kid){
        try{
            // Apex Unit Test Forced Exception for testing puprposes
            utl.Tst.forceException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // A kid is always mandatory, throw error if not set
            if(String.isBlank(kid)){
                throw new GenericException(Constant.MSG_KEY_MANDATORY_ERROR);
            }
            return SecretStore.getRecordValue(kid);
        }catch(Exception e){
            throw new GenericException(e.getMessage());
        }
    }


    /**
     * @description Method set a secret value
     * @param       kid   The key identifier for the secret
     * @param       value The secret value
     */
    global static void setSecret(String kid, String value){
        try{
            // Apex Unit Test Forced Exception for testing puprposes
            utl.Tst.forceException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // A kid is always mandatory, throw error if not set
            if(String.isBlank(kid)){
                throw new GenericException(Constant.MSG_KEY_MANDATORY_ERROR);
            }

            // If the string is blank we can assume we want to delete the secret
            if(String.isNotBlank(value)){
                SecretStore.upsertRecord(kid,value);
            }else{
                deleteSecret(kid);
            }
        }catch(Exception e){
            throw new GenericException(e.getMessage());
        }
    }


    /**
     * @description Method delete the secret related to the input kid.
     * @param       kid The key identifier for the secret
     */
    global static void deleteSecret(String kid){
        try{
            // Apex Unit Test Forced Exception for testing puprposes
            utl.Tst.forceException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // A kid is always mandatory, throw error if not set
            if(String.isBlank(kid)){
                throw new GenericException(Constant.MSG_KEY_MANDATORY_ERROR);
            }

            // Delete the secret and the encryption key
            SecretStore.deleteRecord(kid);
            EncryptionKeyStore.deleteRecord(kid);

        }catch(Exception e){
            throw new GenericException(e.getMessage());
        }
    }
}