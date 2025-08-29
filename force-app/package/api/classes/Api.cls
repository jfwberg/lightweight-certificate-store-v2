/**
 * @author      Justus van den Berg (jfwberg@gmail.com)
 * @date        January 2025
 * @copyright    (jfwberg@gmail.com)
 * @license     MIT (See LICENSE file in the project root)
 * @description A class containing the REST resource mapping for the Certificate store API
 *              capabillities
 * @endpoint    /services/apexrest/certstore/api
 */
@RestResource(urlMapping='/api')
global with sharing class Api {

    /** ******************************************************************************** **
     **                                PRIVATE VARIABLES                                 **
     ** ******************************************************************************** **/
    // When running an Apex test, store the the API response in this variable
    @TestVisible private static ApiResponse testResponse;


    /** **************************************************************************************************** **
     **                                   GLOBAL REST WEB SERVICE METHODS                                    **
     ** **************************************************************************************************** **/

    /**
     * @description    Set the certificate through a web service
     *                 This exists so the certificate store service can be used as a key store for
     *                 external applications
     * @param          kid                          The key id of the key value pair
     * @param          cert                         The PEM X509 Certificate
     * @param          pubKey                       The PEM X509 public key related to the certificate
     * @param          privKey                      The PEM X509 Private Key
     * @false-positive PMD.ExcessiveParameterList   In this case the number of parameters fits better
     *                                              in the overall code structure
     */
    @HttpPatch
    @SuppressWarnings('PMD.ExcessiveParameterList')
    global static void setCertificateThroughWebService(String kid, String cert, String pubKey, String privKey){
        try{
            // Apex Unit Test Forced Exception for testing puprposes
            utl.Tst.forceException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // Validate the user has the correct permission assigned
            Util.checkPermission('API_UPSERT');

            // Make sure this method can only be invoked through an API Call
            if( (!Test.isRunningTest() && Request.getCurrent().getQuiddity() != Quiddity.REST) ||
                utl.Tst.forceCondition('QUIDDITY_EXCEPTION')
            ){
                setError('MSG_QUIDDITY_ERROR', Constant.MSG_QUIDDITY_ERROR);
                return;
            }

            // Throw an error if the API is disabled
            if(!Constant.VAL_API_SET_ENABLED){
                setError('MSG_API_DISABLED_ERROR', Constant.MSG_API_DISABLED_ERROR);
                return;
            }

            // Validate the key is populated
            if(String.isBlank(kid)){
                setError('MSG_KEY_MANDATORY_ERROR', Constant.MSG_KEY_MANDATORY_ERROR);
                return;
            }

            // Insert the certificate
            Secret.setCertificate(
                kid,
                cert,
                pubKey,
                privKey
            );

            // Sets the success response
            setSuccess('SUCCESS');

        // If anything unknown happens, set the error response to the exception details
        }catch(Exception e){
            setError(e.getTypeName(), e.getMessage());
        }
    }


    /**
     * @description Get the encrypted certificate through a web service
     *              This exists so the certificate store service can be used as a key store for
     *              external applications
     * @param       kid The key of the key value pair
     */
    @HttpPost
    global static void getCertificateThroughWebService(String kid){
        try{
            // Apex Unit Test Forced Exception for testing puprposes
            utl.Tst.forceException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // Validate the user has the correct permission assigned
            Util.checkPermission('API_READ');

            // Make sure this method can only be invoked through an API Call
            if( (!Test.isRunningTest() && Request.getCurrent().getQuiddity() != Quiddity.REST) ||
                utl.Tst.forceCondition('QUIDDITY_EXCEPTION')
            ){
                setError('MSG_QUIDDITY_ERROR', Constant.MSG_QUIDDITY_ERROR);
                return;
            }

            // Throw an error if the API is disabled
            if(!Constant.VAL_API_GET_ENABLED){
                setError('MSG_API_DISABLED_ERROR', Constant.MSG_API_DISABLED_ERROR);
                return;
            }

            // Validate the key is populated
            if(String.isBlank(kid)){
                setError('MSG_KEY_MANDATORY_ERROR', Constant.MSG_KEY_MANDATORY_ERROR);
                return;
            }

            // Fetch the certificate data from the secret store
            Certificate certificate = Secret.getCertificate(kid);

            // Create a success API response with the encrypted values
            setSuccess(new Map<String,String>{
                Constant.VAL_CERT_PREFIX     => certificate.getApiEncryptedCertificate(),
                Constant.VAL_PUB_KEY_PREFIX  => certificate.getApiEncryptedPublicKey(),
                Constant.VAL_PRIV_KEY_PREFIX => certificate.getApiEncryptedPrivateKey()
            });

        // If anything unknown happens, set the error response to the exception details
        }catch(Exception e){
            setError(e.getTypeName(), e.getMessage());
        }
    }


    /** ******************************************************************************** **
     **                             PRIVATE SUPPORT METHODS                              **
     ** ******************************************************************************** **/
    /**
     * @description Method to set a successful RestContext response.
     *              Sets the status to 200 and the body to an API response class that mimmics
     *              Salesforce response.
     * @param       data The data to be processed
     */
    private static void setSuccess(Object data){
        // Setup the header
        Restcontext.response.addHeader('Content-Type', 'application/json');

        // On OK return the encrypted secret string
        Restcontext.response.statusCode = 200;

        // Create a simple JSON object containing only the data attribute
        Restcontext.response.responseBody = Blob.valueOf(JSON.serialize(new ApiResponse(data),true));

        // Alllow for testing
        if(Test.isRunningTest()){
            testResponse = new ApiResponse(data);
        }
    }


    /**
     * @description Method to set a standard error RestContext response.
     *              Sets the status to 400 and the body to an API response class that mimmics a
     *              Salesforce Error API response.
     * @param       errorCode    The error code to be returned in the API
     * @param       errorMessage The error message to be returned
     */
    private static void setError(String errorCode, String errorMessage){

        // Setup the header
        Restcontext.response.addHeader('Content-Type', 'application/json');

        // On error, return a standard salesforce API error format
        Restcontext.response.statusCode = 400;

        // Create a standard Salesforce Rest API Error Response, ignoring empty parameters
        Restcontext.response.responseBody = Blob.valueOf(JSON.serialize(new ApiResponse[]{new ApiResponse(errorCode, errorMessage)},true));

        // Alllow for testing
        if(Test.isRunningTest()){
            testResponse = new ApiResponse(errorCode, errorMessage);
        }
    }


    /** ******************************************************************************** **
     **                           API RELATED DATA STRUCTURES                            **
     ** ******************************************************************************** **/
    /**
     * @description Class to represent an API Error so standard salesforce error handling can be used
     */
    @TestVisible
    private class ApiResponse{

        // All data is wrapped in a wrapper object called "data"
        public Object data;

        // Should be called message to confirm with the Salesforce standard
        public String errorCode;
        public String message;

        /**
         * @description Response for a success body
         * @param       data The data to be processed
         */
        public ApiResponse(Object data){
            this.data = data;
        }


        /**
         * @description Constructor to create a standard salesforce API Error response
         * @param       errorCode    The error code to be returned in the API
         * @param       errorMessage The error message to be returned
         */
        public ApiResponse(String errorCode, String errorMessage){
            this.errorCode = errorCode;
            this.message = errorMessage;
        }
    }
}