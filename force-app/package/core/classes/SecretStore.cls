/**
 * @author         Justus van den Berg (jfwberg@gmail.com)
 * @date           January 2025
 * @copyright       (jfwberg@gmail.com)
 * @license        MIT (See LICENSE file in the project root)
 * @description    Class to manage everything around connecting to the secret store
 */
@SuppressWarnings('PMD.OneDeclarationPerLine')
public with sharing class SecretStore implements DataStore{

    // SObject type the sObject where the secrets are stored
    private  static final SObjectType SOBJECT_TYPE = Schema.Secret_Store__c.getSObjectType();

    /**
     * @description Method to generate a hash that is used for the record name
     * @param       kid The kid of the kid value pair
     * @return      The name hash
     * @note        Should be private if it wasnt for the data store interface
     */
    public static String getRecordName(String kid){
        String nameHash = Util.sha1Hash(String.join(
            new String[]{
                Constant.VAL_ORG_ID,
                kid,
                Constant.VAL_SECRET_STORE_NAME_HASH_SALT
            },
            '_'
        ));
        return nameHash.Length() > Constant.VAL_HASH_LENGTH ? nameHash.subString(0,Constant.VAL_HASH_LENGTH) : nameHash;
    }


    /**
     * @description Method to fetch a stored record and concatenate all fields to it's full value
     * @param       kid                  The kid of the kid value pair
     * @return      The full encrypted value
     */
    public static String getRecordValue(String kid){

        // Validate the user has the correct permission assigned
        Util.checkPermission('READ_SECRET');

        // Validate the use has the correct object permissions assigned
        Util.checkReadAccess(SOBJECT_TYPE);

        // Fetch the record instance
        Secret_Store__c record = Secret_Store__c.getInstance(getRecordName(kid));

        // Return the decrypted value, if no value is found return null to prevent hackers
        // to find out if a value for a key exists or the user simply does not have access to the record
        return record != null ?
            EncryptionUtil.decryptString(kid, getConcatValue(20,record)?.trim()) :
            null
        ;
    }


    /**
     * @description method to execute the upsert of a new record
     * @param kid   The Id of the key value pair
     * @param value The value of the key value pair
     */
    public static void upsertRecord(String kid, String value){

        // Validate the user has the correct permission assigned
        Util.checkPermission('UPSERT_SECRET');

        // Upsert the records based on their name
        upsert as system generateRecord(kid, value) Name;
    }


    /**
     * @description Method to delete a stored record
     * @param       kid The key identifier for the record
     */
    public static void deleteRecord(String kid){

        // Validate the user has the correct permission assigned
        Util.checkPermission('DELETE_SECRET');

        // Fetch the record instance
        Secret_Store__c record = Secret_Store__c.getInstance(getRecordName(kid));

        // Check the record exists or jsut return null
        if(record != null){
            delete as system record;
        }
    }


    /**
     * @description Method for creating a new certificate store record. It takes care of the encryption
     *              and splitting of the values
     * @param       kid   The kid of the kid value pair
     * @param       value The value to be stored in the certificate store record
     * @return      A new Secret_Store__c record with a kid and a value
     * @note         Should be private if it wasnt for the data store interface
     */
    public static Secret_Store__c generateRecord(String kid, String value){

        // Encrypt the data values
        value = EncryptionUtil.encryptString(kid, value);

        // Create a new secret store object
        Secret_Store__c record = new Secret_Store__c();
        record.Name = getRecordName(kid);

        // Clear out any existing data in case of smaller value updates
        for(Integer i=0, max=19;i<max;i++){
            record.put(valueFieldName(i), null);
        }

        // Split the value into multiple parts
        String[] valueParts = Util.splitStringBySize(value, 255);

        // Devide the string parts of multiple fields
        for(Integer i=0, max=valueParts.size();i<max;i++){
            record.put(valueFieldName(i), valueParts[i]);
        }

        return record;
    }


    /** ******************************************************************************** **
     **                             PRIVATE SUPPORT METHODS                              **
     ** ******************************************************************************** **/
    /**
     * @description Method to get concatenate multiple value fields on an sObject
     * @param       numberOfFields  The number of fields
     * @param       dataStoreRecord The data store record where the fields are located
     * @return      A concatenated string based on sObject values
     */
    private static String getConcatValue(Decimal numberOfFields, SObject dataStoreRecord){
        String encryptedValue ='';
        for(Integer i=0; i<Integer.valueOf(numberOfFields); i++){
            String data = (String) dataStoreRecord.get(valueFieldName(i));
            encryptedValue+=(String.isNotBlank(data)) ? data : '';
        }

        // Make sure to return a blank string and not null
        return (String.isNotBlank(encryptedValue)) ? encryptedValue.trim() : '';
    }


    /**
     * @description Method to generate a field name for the multiple value fields
     * @param       i The iterating Integer
     * @return      The field name
     */
    private static String valueFieldName(Integer i){
        return ('Value_'+((i<9)? '0' + String.valueOf(i+1) : String.valueOf(i+1)) + '__c');
    }
}