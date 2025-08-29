/**
 * @author         Justus van den Berg (jfwberg@gmail.com)
 * @date           January 2025
 * @copyright       (jfwberg@gmail.com)
 * @license        MIT (See LICENSE file in the project root)
 * @description    Global class with alll API Encryption Key Methods
 */
@SuppressWarnings('PMD.AvoidGlobalModifier')
global with sharing class Encryption{

    /** ******************************************************************************** **
     **                                  GLOBAL METHODS                                  **
     ** ******************************************************************************** **/
    /**
     * @description Method to reset the API encryption key
     * @return      The Base64 encoded encryption key
     * @note        !! Handle with extreme care and use only if required !!
     */
    global static String resetApiEncryptionKey(){
        return setApiEncryptionKey(null);
    }


    /**
     * @description Method to get the API encryption key
     * @return      The Base64 encoded encryption key
     * @note        !! Handle with extreme care and use only if required !!
     */
    global static String getApiEncryptionKey(){
        try{
            // Apex Unit Test Forced Exception for testing puprposes
            utl.Tst.forceException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // Generate a new API encryption key, use the org Id here as a KID extension in case somebody calls
            // a certificate "api" that is not uncommon
            return EncryptionKeyStore.getRecordValue(Constant.VAL_API_KID);

        }catch(Exception e){
            throw new GenericException(String.format(Constant.MSG_RESET_ENCRYPTION_KEY_ERROR, new String[]{e.getMessage()}));
        }
    }


    /**
     * @description Method that allows you to set your own custom encryption kid
     *              Needs to be a B64 encoded 256 bit AES kid, this is not recommended, but if you want
     *              to sync keys over multiple storage apps, this is the way to do it.
     * @param       encryptionKey A Base64 encoded 256 bit AES encryption kid
     * @return      The new B64 encodeded encryption kid
     */
    global static String setApiEncryptionKey(String encryptionKey){
        try{
            // Apex Unit Test Forced Exception for testing puprposes
            utl.Tst.forceException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // Delete the existing API encryption key
            deleteApiEncryptionKey();

            // If there is a custom encryption key, upsert it here or a random one is generated
            if(String.isNotBlank(encryptionKey)){
                EncryptionKeyStore.upsertRecord(Constant.VAL_API_KID, encryptionKey);
            }

            // Generate a new API encryption key, use the org Id here as a KID extension in case somebody calls
            // a certificate "api" that is not uncommon
            return EncryptionKeyStore.getRecordValue(Constant.VAL_API_KID);

        }catch(Exception e){
            throw new GenericException(String.format(Constant.MSG_RESET_ENCRYPTION_KEY_ERROR, new String[]{e.getMessage()}));
        }
    }


    /**
     * @description Method to delete the encryption kid
     *              Please note that if you delete the kid, all data encrypted with the existing
     *              encryption kid will become unreadable so all secrets are deleted as a result
     */
    global static void deleteApiEncryptionKey(){
        try{
            // Apex Unit Test Forced Exception for testing puprposes
            utl.Tst.forceException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // Delete the API encryption key
            EncryptionKeyStore.deleteRecord(Constant.VAL_API_KID);

        }catch(Exception e){
            throw new GenericException(String.format(Constant.MSG_DELETE_ENCRYPTION_KEY_ERROR, new String[]{e.getMessage()}));
        }
    }
}