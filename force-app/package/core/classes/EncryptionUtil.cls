/**
 * @author         Justus van den Berg (jfwberg@gmail.com)
 * @date           January 2025
 * @copyright       (jfwberg@gmail.com)
 * @license        MIT (See LICENSE file in the project root)
 * @description    Class containing utilties related to encryption
 */
public with sharing class EncryptionUtil {
    /**
     * @description Method to decrypt the input string
     * @param       kid   The key identifier
     * @param       value The value to decrypt
     * @return      The original plain text value
     */
    public static String decryptString(String kid, String value){
        return String.isNotBlank(value) ? Crypto.decryptWithManagedIV(
            Constant.VAL_ENCRYPTION_ALGORITHM,
            EncodingUtil.base64Decode(EncryptionKeyStore.getRecordValue(kid)),
            EncodingUtil.base64Decode(value)
        ).toString() : null;
    }


    /**
     * @description Method to encrypt a string
     * @param       kid   The kid identifier of the kid value pair
     * @param       value The value to be encrypted
     * @return      The B64 encoded encrypted string
     */
    public static String encryptString(String kid, String value){
        return String.isNotBlank(value) ? EncodingUtil.base64Encode(
            Crypto.encryptWithManagedIV(
                Constant.VAL_ENCRYPTION_ALGORITHM,
                EncodingUtil.base64Decode(EncryptionKeyStore.getRecordValue(kid)),
                Blob.valueOf(value)
            )
        ) : null;
    }
}