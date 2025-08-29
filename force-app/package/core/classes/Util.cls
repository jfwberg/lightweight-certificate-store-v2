/**
 * @author         Justus van den Berg (jfwberg@gmail.com)
 * @date           January 2025
 * @copyright       (jfwberg@gmail.com)
 * @license        MIT (See LICENSE file in the project root)
 * @description Class that contain utilities that are fully self-contained
 */
public with sharing class Util {

    /** ******************************************************************************** **
     **                          CERTIFICATE UTILITY METHODS                             **
     ** ******************************************************************************** **/
    /**
     * @description Method to generate a SHA256 signature
     * @param       dataToSign       The data that needs to be signed
     * @param       privKey          The PEM X509 Private Key
     * @return      Base 64 Encoded SHA256 signature
     * @throws      GenericException There is an error whilst creating the signature
     */
    public static String createSignature(String dataToSign, String privKey){
        try{
            // Return a blank value if there is no private kid
            if(String.isBlank((privKey))){
                return '';
            }

            return EncodingUtil.base64Encode(
                Crypto.sign(
                    Constant.VAL_SIGNATURE_ALGORITHM,  // The algorith you want to use
                    Blob.valueOf(dataToSign),          // Convert the string to a blog
                    EncodingUtil.base64Decode(privKey) // decode converts string into a blob
                )
            );
        }catch(System.SecurityException e){
            if(e.getMessage().contains(Constant.VAL_INVALID_CRYPTO_KEY)){
                return '';
            }
            throw new GenericException(e.getMessage());
        }catch(Exception e){
            throw new GenericException(e.getMessage());
        }
    }


    /**
     * @description Method to verify a SHA256 signature
     * @param       dataToVerify     The data that needs to be verified
     * @param       signature        The B64 encoded signature that needs to be verified
     * @param       pubKey           The PEM X509 public kid related to the certificate
     * @return      True if the signature is valid, otherwise false
     * @throws      GenericException There is an issue with the verification of the signature
     */
    public static Boolean verifySignature(String dataToVerify, String signature, String pubKey){
        try{
            // Return a false if there is a invalid input data
            if(String.isBlank(signature) || String.isBlank(pubKey)  ){
                return false;
            }

            return Crypto.verify(
                Constant.VAL_SIGNATURE_ALGORITHM,       // The algorith you want to use
                Blob.valueOf(dataToVerify),             // Convert to blob
                EncodingUtil.base64Decode(signature),   // Creates Blob from String
                EncodingUtil.base64Decode(pubKey)       // Creates Blob from String
            );
        }catch(System.SecurityException e){
            if(e.getMessage().contains(Constant.VAL_INVALID_CRYPTO_KEY)){
                return false;
            }
            throw new GenericException(e.getMessage());
        }catch(Exception e){
            throw new GenericException(e.getMessage());
        }
    }


    /**
     * @description Depending on how your private kid is stored you might need a sanitization method to
     *              use it in apex.
     *              Apex requires you to remove the header, footer, line breaks and any whitespace from
     *              the Cert / pubKey / PrivKey
     *              A simple regex to first remove the header / footer (anything between "-") followed
     *              by removing all "-" characters and finally remove all whitespace
     * @param       value The data to be sanatized
     * @return      A PEM x509 certificate / public or private kid format without headers
    */
    public static String sanatizeX509ForApexMethods(String value){
        return value.replaceAll('-(.*?)-','')
                    .replace('-', '')
                    .replaceAll('(\\s+)', '')
        ;
    }


    /** ******************************************************************************** **
     **                             RECORD STORE RELATED METHODS                         **
     ** ******************************************************************************** **/
    /**
     * @description Method to generate the Kid for a specfic type (i.e. cert, privKey, pubKey or API)
     * @param       kid    The kid of the kid value pair
     * @param       prefix The prefix for the kid
     * @return      The Kid with the prefix
     */
    public static String keyId(String kid, String prefix){
        return String.join(new String[]{kid,prefix},'_');
    }


    /**
     * @description Method to create a SHA1 hash
     * @param value The value to be hashed
     * @return A HEX representation of a SHA1 hash
     */
    public static String sha1Hash(String value){
        if(String.isBlank(value)){return null;}
        return EncodingUtil.convertToHex(Crypto.generateDigest('SHA1', Blob.valueOf(value)));
    }


    /**
     * @description Method to split string into pieces
     * @param       value     The string to be split
     * @param       chunkSize The chuck size of each piece of the string
     * @return      A list of strings pieces based on the defined size
     */
    public static String[] splitStringBySize(String value, Integer chunkSize){

        // Create an output list
        String[] outputList =  new String[]{};

        // When the input is empty return an emptuy list
        if(String.isBlank(value)){
            return outputList;
        }

        // Input validation
        if(chunkSize == null || chunkSize < 1 ){
            throw new GenericException(Constant.MSG_INVALID_SPLIT_SIZE_ERROR);
        }

        // Length of the value
        Integer length = value.length();

        // In case the split size is greater than the length
        // return the string immediatly as there is no need to calculate
        if(chunkSize > length){
            return new String[]{value};
        }

        // Get the number of parts based on the field length
        // Apex's weird rounding functions force me to use the decimal and devide function for the bloody ceil function to work
        Integer numberOfParts = Integer.valueOf(Math.ceil(Decimal.valueOf(length).divide(chunkSize, 10)));

        // Split the string in parts equal to the chunkSize value
        // Make sure the last value is the remainder of the length to not go out of bounds
        for(Integer i =0; i<numberOfParts; i++){
            outputList.add(
                value.substring(
                    (i * chunkSize),
                    (i < numberOfParts-1) ? ((i * chunkSize) + chunkSize) : ((i*chunkSize) + (length - (i*chunkSize)))
                )
            );
        }
        return outputList;
    }


    /** ******************************************************************************** **
     **                          GENERIC CRUD ACCESS CHECK METHODS                       **
     ** ******************************************************************************** **/
    /**
     * @description Method to validate the current user has READ access to a specific sObject
     * @param       sObjectType      The SObjectType for the sObject that needs to be loaded
     * @throws      GenericException When the user does not have read access
     */
    public static void checkReadAccess(Schema.SObjectType sObjectType){
        if(!sObjectType.getDescribe(SObjectDescribeOptions.DEFERRED).isAccessible()){
            throw new GenericException(String.format(Constant.MSG_NO_ACCESS_EXCEPTION_MESSAGE,new String[]{'READ',String.valueOf(sObjectType)}));
        }
    }


    /**
     * @description Method to check if a user has a certain custom permission
     * @param       permissionName   The name of the custom permission
     * @throws      GenericException User doesnt have the right permission
     */
    public static void checkPermission(String permissionName){
        if(!FeatureManagement.checkPermission(permissionName)){
            throw new GenericException(String.format(
                Constant.MSG_NO_PERMISSION_MESSAGE,
                new String[]{
                    permissionName
                }
            ));
        }
    }
}