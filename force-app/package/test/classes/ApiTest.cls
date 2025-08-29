/**
 * @author      Justus van den Berg (jfwberg@gmail.com)
 * @date        January 2025
 * @copyright    (jfwberg@gmail.com)
 * @license     MIT (See LICENSE file in the project root)
 * @description Test class for the API class
 */
@IsTest
@SuppressWarnings('PMD.ApexAssertionsShouldIncludeMessage,PMD.ApexUnitTestClassShouldHaveAsserts')
private with sharing class ApiTest {

    // Create the user for the test
    private static final User API_USER  = utl.Tst.createRunAsUser(
        utl.Tst.MINIMUM_ACCESS_PROFILE,
        Constant.VAL_PERM_SET_API_NAME
    );


    @IsTest
    static void testSetSecretThroughWebService(){

        Test.startTest();
        System.runAs(API_USER){

            // Setup the rest context
            RestContext.response = new RestResponse();

            // Set the certificate
            Api.setCertificateThroughWebService(
                'testCert',
                utl.Tst.getStaticResourceBody(Constant.VAL_CERT_SR_NAME),
                utl.Tst.getStaticResourceBody(Constant.VAL_PUB_KEY_SR_NAME),
                utl.Tst.getStaticResourceBody(Constant.VAL_PRIV_KEY_SR_NAME)
            );

            // Validate we get the data we expect
            Assert.areEqual('SUCCESS', Api.testResponse.data, 'Expected SUCCESS returned from the web service');

            // Test a key that is invalid
            Api.setCertificateThroughWebService('','','','');

            // Validate there now is an error message
            Assert.areEqual(
                Constant.MSG_KEY_MANDATORY_ERROR,
                Api.testResponse.message,
                'Expected the certifcate store to have an key mandatory error message populated'
            );
        }
        Test.stopTest();
    }


    @IsTest
    static void testSetSecretThroughWebServiceException(){

        Test.startTest();
        System.runAs(API_USER){
            // Setup the rest context
            RestContext.response = new RestResponse();

            // Force an exception
            utl.Tst.addForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // Execute method
            Api.setCertificateThroughWebService(null,null,null,null);

            // Assert the expected message with actual message on the response
            utl.Tst.assertExceptionMessage(
                utl.Tst.getForcedExceptionMessage(),
                Api.testResponse.message
            );

            // Remove the forced exception
            utl.Tst.removeForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
        }
        Test.stopTest();
    }


    @IsTest
    static void testSetSecretThroughWebServiceQuiddityException(){
        Test.startTest();
        System.runAs(API_USER){
            // Setup the rest context
            RestContext.response = new RestResponse();

            // Force an exception
            utl.Tst.addForcedCondition('QUIDDITY_EXCEPTION');

            // Execute method
            Api.setCertificateThroughWebService(null,null,null,null);

            // Assert the expected message with actual message on the response
            utl.Tst.assertExceptionMessage(
                Constant.MSG_QUIDDITY_ERROR,
                Api.testResponse.message
            );

            // Remove the forced exception
            utl.Tst.removeForcedCondition('QUIDDITY_EXCEPTION');
        }
        Test.stopTest();
    }


    @IsTest
    static void testGetSecretThroughWebService(){
        Test.startTest();
        System.runAs(API_USER){
            // Setup the rest context
            RestContext.response = new RestResponse();

            // Set the certificate
            Secret.setCertificate(
                'testCert',
                utl.Tst.getStaticResourceBody(Constant.VAL_CERT_SR_NAME),
                utl.Tst.getStaticResourceBody(Constant.VAL_PUB_KEY_SR_NAME),
                utl.Tst.getStaticResourceBody(Constant.VAL_PRIV_KEY_SR_NAME)
            );

            // Get the test certificate
            Certificate cert = Secret.getCertificate('testCert');

            // Execute web service call
            Api.getCertificateThroughWebService('testCert');

            // Validate we get the data we expect for the decrypted values
            Assert.areEqual(
                EncryptionUtil.decryptString(Constant.VAL_API_KID,cert.getApiEncryptedCertificate()),
                EncryptionUtil.decryptString(Constant.VAL_API_KID,(String)((Map<String,Object>)Api.testResponse.data).get(Constant.VAL_CERT_PREFIX)),
                'Expected the encrypted values returned from the web service to be equal'
            );

            // Validate we get the data we expect for the decrypted values
            Assert.areEqual(
                EncryptionUtil.decryptString(Constant.VAL_API_KID,cert.getApiEncryptedPublicKey()),
                EncryptionUtil.decryptString(Constant.VAL_API_KID,(String)((Map<String,Object>)Api.testResponse.data).get(Constant.VAL_PUB_KEY_PREFIX)),
                'Expected the encrypted values returned from the web service to be equal'
            );

            // Validate we get the data we expect for the decrypted values
            Assert.areEqual(
                EncryptionUtil.decryptString(Constant.VAL_API_KID,cert.getApiEncryptedPrivateKey()),
                EncryptionUtil.decryptString(Constant.VAL_API_KID,(String)((Map<String,Object>)Api.testResponse.data).get(Constant.VAL_PRIV_KEY_PREFIX)),
                'Expected the encrypted values returned from the web service to be equal'
            );

            // Test a key that is invalid
            Api.getCertificateThroughWebService('');

            // Validate there now is an error essage
            Assert.areEqual(
                Constant.MSG_KEY_MANDATORY_ERROR,
                Api.testResponse.message,
                'Expected the certifcate store to have an key mandatory error message populated'
            );

            // Delete the encyption key so all the other tests don't fail afterwards
            Encryption.deleteApiEncryptionKey();
        }
    }


    @IsTest
    static void testGetSecretThroughWebServiceException(){
        Test.startTest();
        System.runAs(API_USER){
            // Setup the rest context
            RestContext.response = new RestResponse();

            // Force an exception
            utl.Tst.addForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

            // Execute method
            Api.getCertificateThroughWebService(null);

            // Assert the expected message with actual message on the response
            utl.Tst.assertExceptionMessage(
                utl.Tst.getForcedExceptionMessage(),
                Api.testResponse.message
            );

            // Remove the forced exception
            utl.Tst.removeForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
        }
        Test.stopTest();
    }


    @IsTest
    static void testGetSecretThroughWebServiceQuiddityException(){
        Test.startTest();
        System.runAs(API_USER){
            // Setup the rest context
            RestContext.response = new RestResponse();

            // Force an exception
            utl.Tst.addForcedCondition('QUIDDITY_EXCEPTION');

            // Execute method
            Api.getCertificateThroughWebService(null);

            // Assert the expected message with actual message on the response
            utl.Tst.assertExceptionMessage(
                Constant.MSG_QUIDDITY_ERROR,
                Api.testResponse.message
            );

            // Remove the forced exception
            utl.Tst.removeForcedCondition('QUIDDITY_EXCEPTION');
        }
        Test.stopTest();
    }
}