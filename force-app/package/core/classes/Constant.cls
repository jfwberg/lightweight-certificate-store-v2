/**
 * @author         Justus van den Berg (jfwberg@gmail.com)
 * @date           January 2025
 * @copyright       (jfwberg@gmail.com)
 * @license        MIT (See LICENSE file in the project root)
 * @description    Class containing all constants
 */
public with sharing class Constant {

    // The org Id is used for all values and encryption keys, so it's better to call it only once
    public static final String  VAL_ORG_ID                        = UserInfo.getOrganizationId();

    // The maximum length of a name hash, in this case 38 to match the max length of a custom setting name
    public static final Integer VAL_HASH_LENGTH                   = 38;

    // Permissions Set Names
    public static final String VAL_PERM_SET_API_NAME              = 'Lightweight_Certificate_Store_Api';
    public static final String VAL_PERM_SET_USER_NAME             = 'Lightweight_Certificate_Store_User';
    public static final String VAL_PERM_SET_ADMIN_NAME            = 'Lightweight_Certificate_Store_Admin';

    // Change this in your own implementation to something random
    // Secret store name hash is for the secret store custom setting record name
    // Enckey store name hash is for the encryption key store custom setting record name
    // !! Make sure this is removed in any repositories - visible only as an example !!
    public static final String  VAL_SECRET_STORE_NAME_HASH_SALT   = ',#PI2)Ka:h>Qc - REPLACE ME - 8gAC5r`Ys Q[2V+V>^^%"';
    public static final String  VAL_ENCKEY_STORE_NAME_HASH_SALT   = ',#PI2)Ka:h>Qc - REPLACE ME - 8gAC5r`Ys Q[2V+V>^^%"';

    // Store related settings
    public static final String  VAL_ENCRYPTION_ALGORITHM          = Setting__mdt.getInstance('VAL_ENCRYPTION_ALGORITHM').Value__c;
    public static final String  VAL_SIGNATURE_ALGORITHM           = Setting__mdt.getInstance('VAL_SIGNATURE_ALGORITHM').Value__c;

    // API Related Settings
    public static final Boolean VAL_API_GET_ENABLED               = Setting__mdt.getInstance('VAL_API_GET_ENABLED').Value__c == 'true';
    public static final Boolean VAL_API_SET_ENABLED               = Setting__mdt.getInstance('VAL_API_SET_ENABLED').Value__c == 'true';
    
    // Test util exception types
    public static final String  VAL_CATCH_BLOCK_EXCEPTION         = 'CATCH_BLOCK_EXCEPTION';

    // Specific Exception Message
    public static final String  VAL_INVALID_CRYPTO_KEY            = 'Invalid Crypto Key';
    public static final String  VAL_ENCR_DECR_VALIDATION          = 'The quick brown fox jumps over the lazy dog';

    // The unique key identifier for the API encryption key
    public static final String  VAL_API_KID                       = String.join(new String[]{VAL_ORG_ID,Constant.VAL_API_PREFIX}, '_');

    // Prefixes to identify each part of the certificate in the store object
    public static final String  VAL_API_PREFIX                    = 'api';
    public static final String  VAL_CERT_PREFIX                   = 'cert';
    public static final String  VAL_PUB_KEY_PREFIX                = 'pubKey';
    public static final String  VAL_PRIV_KEY_PREFIX               = 'privKey';

    // Names of the test data static resource files
    public static final String  VAL_CERT_SR_NAME                  = 'CertStore_Apex_Test_Class_Cert';
    public static final String  VAL_PUB_KEY_SR_NAME               = 'CertStore_Apex_Test_Class_PubKey';
    public static final String  VAL_PRIV_KEY_SR_NAME              = 'CertStore_Apex_Test_Class_PrivKey';

    // (Error) Messages
    public static final String  MSG_RESET_ENCRYPTION_KEY_ERROR    = 'There was an error whilst resetting the certificate store encryption key: {0}';
    public static final String  MSG_DELETE_ENCRYPTION_KEY_ERROR   = 'There was an error whilst deleting the certificate store encryption key: {0}';
    public static final String  MSG_INVALID_KEY_PAIR_ERROR        = 'The public and private key pair is invalid. Please provide the matching public and private key pair';
    public final static String  MSG_INVALID_SPLIT_SIZE_ERROR      = 'The string split length should be greater than 0';
    public static final String  MSG_NO_ACCESS_EXCEPTION_MESSAGE   = 'The current user does not have "{0}" access to the {1} Custom Setting';
    public static final String  MSG_INVALID_METHOD_CALLED_MSG     = 'The method {0} does not exist on class {1}.';
    public static final String  MSG_API_DISABLED_ERROR            = 'The Certificate Store API is been disabled';
    public static final String  MSG_QUIDDITY_ERROR                = 'The requested method can only be invoked in an Apex REST Web Service execution context';
    public static final String  MSG_KEY_MANDATORY_ERROR           = 'The "key" attribute is mandatory in the request body and cannot be blank.';
    public static final String  MSG_NO_PERMISSION_MESSAGE         = 'The current user does not have the "{0}" permission.';
}