/**
 * @author      Justus van den Berg (jfwberg@gmail.com)
 * @date        January 2025
 * @copyright    (jfwberg@gmail.com)
 * @license     MIT (See LICENSE file in the project root)
 * @description Test class for the Secret class
 */
@IsTest
@SuppressWarnings('PMD.ApexAssertionsShouldIncludeMessage,PMD.ApexUnitTestClassShouldHaveAsserts')
private with sharing class SecretTest {

    // Create the user for the test
    private static final User ADMIN_USER  = utl.Tst.createRunAsUser(
        utl.Tst.MINIMUM_ACCESS_PROFILE,
        Constant.VAL_PERM_SET_ADMIN_NAME
    );

    // Create the user for the test
    private static final User NORMAL_USER  = utl.Tst.createRunAsUser(
        utl.Tst.MINIMUM_ACCESS_PROFILE,
        Constant.VAL_PERM_SET_USER_NAME
    );


    @IsTest
    static void testSetAndGetAndDelete(){
        Test.startTest();
        System.runAs(ADMIN_USER){
            // Set the certificate
            Secret.setCertificate(
                'testCert',
                utl.Tst.getStaticResourceBody(Constant.VAL_CERT_SR_NAME),
                utl.Tst.getStaticResourceBody(Constant.VAL_PUB_KEY_SR_NAME),
                utl.Tst.getStaticResourceBody(Constant.VAL_PRIV_KEY_SR_NAME),
                true
            );

            // Get the test certificate
            Certificate cert =  Secret.getCertificate('testCert');

            // Validate the kid pair matches
            Assert.areEqual(true, cert.validate());

            // Coverage but tested for nulls later
            cert.getApexSanitizedCertificate();
            cert.getApexSanitizedPublicKey();
            cert.getApexSanitizedPrivateKey();

            // Validate the values
            Assert.areEqual(utl.Tst.getStaticResourceBody(Constant.VAL_CERT_SR_NAME),        cert.getPlainTextCertificate());
            Assert.areEqual(utl.Tst.getStaticResourceBody(Constant.VAL_PUB_KEY_SR_NAME),    cert.getPlainTextPublicKey());
            Assert.areEqual(utl.Tst.getStaticResourceBody(Constant.VAL_PRIV_KEY_SR_NAME),    cert.getPlainTextPrivateKey());

            // Pre delete check
            Assert.areEqual(3, [SELECT Count() FROM Secret_Store__c],         'Expected to have 3 Secret_Store__c records');
            Assert.areEqual(3, [SELECT Count() FROM Encryption_Key_Store__c], 'Expected to have 3 Encryption_Key_Store__c records');

            // Delete the certificate by setting all values for an existing certifcate to null or blank
            Secret.setCertificate(
                'testCert',
                null,
                null,
                null
            );

            // Check recrd count
            Assert.areEqual(0, [SELECT Count() FROM Secret_Store__c],         'Expected to have 0 Secret_Store__c records');
            Assert.areEqual(0, [SELECT Count() FROM Encryption_Key_Store__c], 'Expected to have 0 Encryption_Key_Store__c records');

            // This should now be an empty certificate
            cert =  Secret.getCertificate('testCert');

            // Make sure these methods now return null
            Assert.areEqual(null, cert.getApexSanitizedCertificate());
            Assert.areEqual(null, cert.getApexSanitizedPublicKey());
            Assert.areEqual(null, cert.getApexSanitizedPrivateKey());
        }
        Test.stopTest();
    }


    @IsTest
    static void testPartialInsert(){
        Test.startTest();
        System.runAs(ADMIN_USER){
            // Set the certificate with empty values, this is valid
            Secret.setCertificate(
                'testCert',
                null,
                null,
                utl.Tst.getStaticResourceBody(Constant.VAL_PRIV_KEY_SR_NAME)
            );

            // Get the test certificate
            Certificate cert =  Secret.getCertificate('testCert');

            // Validate the kid pair matches
            Assert.areEqual(false, cert.validate());

            // Validate the values
            Assert.areEqual(null,    cert.getPlainTextCertificate());
            Assert.areEqual(null,    cert.getPlainTextPublicKey());
            Assert.areEqual(utl.Tst.getStaticResourceBody(Constant.VAL_PRIV_KEY_SR_NAME), cert.getPlainTextPrivateKey());

            // Because we only inserted 1 value, we should have 1 record of each
            Assert.areEqual(1, [SELECT Count() FROM Secret_Store__c]);
            Assert.areEqual(1, [SELECT Count() FROM Encryption_Key_Store__c]);
        }
        Test.stopTest();
    }


    @IsTest
    static void testInsertException(){
        Test.startTest();
        System.runAs(ADMIN_USER){
            try{
                // Set the certificate with empty values, this is valid
                Secret.setCertificate(
                    null,
                    null,
                    null,
                    null
                );

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(GenericException e){
                utl.Tst.assertExceptionMessage(Constant.MSG_KEY_MANDATORY_ERROR, e);
            }


            // Test invalid kid pair exception
            try{
                Secret.setCertificate(
                    'testCert',
                    'a',
                    'b',
                    'c',
                    true
                );

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                Assert.areEqual(true, e.getTypeName() == String.valueOf(GenericException.class));
                utl.Tst.assertExceptionMessage(Constant.MSG_INVALID_KEY_PAIR_ERROR, e);
            }
        }
        Test.stopTest();
    }


    @IsTest
    static void testNoKeyExceptionsOnSetGet(){
        Test.startTest();
        System.runAs(ADMIN_USER){
            try{
                // Set the certificate with empty values, this is valid
                Secret.setCertificate(
                    '',
                    null,
                    null,
                    null
                );

                // Valid ate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(GenericException e){
                utl.Tst.assertExceptionMessage(Constant.MSG_KEY_MANDATORY_ERROR, e);
            }

            try{
                // Set the certificate with empty values, this is valid
                Secret.getCertificate(null);

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(GenericException e){
                utl.Tst.assertExceptionMessage(Constant.MSG_KEY_MANDATORY_ERROR, e);
            }
        }
        Test.stopTest();
    }


    /** ******************************************************************************** **
     **                              SECRET VALUE METHODS                                **
     ** ******************************************************************************** **/
    /**
     * @description Method to test setting and getting a secret
     */
    @IsTest
    static void testGetSetDeleteSecret(){
        Test.startTest();
        System.runAs(ADMIN_USER){
            // create the secret value
            Secret.setSecret('test','test');

            // get the secret value
            Assert.areEqual('test', Secret.getSecret('test'));

            // Check the correct secrets have been created
            Assert.areEqual(1, [SELECT Count() FROM Secret_Store__c],           'Expected Secret_Store__c to have 1 record');
            Assert.areEqual(1, [SELECT Count() FROM Encryption_Key_Store__c],   'Expected Encryption_Key_Store__c to have 1 record');

            // A non existing secret should return null
            Assert.areEqual(null, Secret.getSecret('invalid'));

            // Setting an existing value to blank should remove the value
            Secret.setSecret('test','');

            // Check the correct secrets have been created
            Assert.areEqual(0, [SELECT Count() FROM Secret_Store__c],           'Expected Secret_Store__c to have 0 records');
            Assert.areEqual(0, [SELECT Count() FROM Encryption_Key_Store__c],   'Expected Encryption_Key_Store__c to have 0 records');
        }
        Test.stopTest();
    }

    @IsTest
    static void testGetSetDeleteSecretExceptions(){
        Test.startTest();
        System.runAs(ADMIN_USER){
            try{
                Secret.getSecret(null);

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                utl.Tst.assertExceptionMessage(Constant.MSG_KEY_MANDATORY_ERROR, e);
            }

            try{
                Secret.setSecret(null,null);

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                utl.Tst.assertExceptionMessage(Constant.MSG_KEY_MANDATORY_ERROR, e);
            }

            try{
                Secret.deleteSecret(null);

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                utl.Tst.assertExceptionMessage(Constant.MSG_KEY_MANDATORY_ERROR, e);
            }
        }
        Test.stopTest();
    }


    @IsTest
    static void testSecretExceptions(){
        Test.startTest();
        System.runAs(ADMIN_USER){
            // Test the validation of a value that is too long
            try{
                utl.Tst.addForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
                Secret.getCertificate('test');

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                utl.Tst.assertExceptionMessage(utl.Tst.getForcedExceptionMessage(),e);
            }

            // Test the validation of a value that is too long
            try{
                utl.Tst.addForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
                Secret.deleteCertificate('test');

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                utl.Tst.assertExceptionMessage(utl.Tst.getForcedExceptionMessage(),e);
            }

            // Test the validation of a value that is too long
            try{
                utl.Tst.addForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
                Secret.setCertificate(null,null,null,null);

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                utl.Tst.assertExceptionMessage(utl.Tst.getForcedExceptionMessage(),e);
            }


            // Test the validation of a value that is too long
            try{
                utl.Tst.addForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
                Secret.getSecret(null);

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                utl.Tst.assertExceptionMessage(utl.Tst.getForcedExceptionMessage(),e);
            }

            // Test the validation of a value that is too long
            try{
                utl.Tst.addForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
                Secret.setSecret(null,null);

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                utl.Tst.assertExceptionMessage(utl.Tst.getForcedExceptionMessage(),e);
            }

            // Test the validation of a value that is too long
            try{
                utl.Tst.addForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
                Secret.deleteSecret(null);

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                utl.Tst.assertExceptionMessage(utl.Tst.getForcedExceptionMessage(),e);
            }
        }
        Test.stopTest();
    }


    @IsTest
    static void testInsertAsAdminReadAsUser(){

        Test.startTest();
        System.runAs(ADMIN_USER){

            // Test set certificate
            Secret.setCertificate(
                'test',
                utl.Tst.getStaticResourceBody(Constant.VAL_CERT_SR_NAME),
                utl.Tst.getStaticResourceBody(Constant.VAL_PUB_KEY_SR_NAME),
                utl.Tst.getStaticResourceBody(Constant.VAL_PRIV_KEY_SR_NAME),
                true
            );
        }

        System.runAs(NORMAL_USER){
            Certificate cert = Secret.getCertificate('test');
            Assert.areEqual(cert.getPlainTextCertificate(), utl.Tst.getStaticResourceBody(Constant.VAL_CERT_SR_NAME    ));
            Assert.areEqual(cert.getPlainTextPublicKey(),   utl.Tst.getStaticResourceBody(Constant.VAL_PUB_KEY_SR_NAME ));
            Assert.areEqual(cert.getPlainTextPrivateKey(),  utl.Tst.getStaticResourceBody(Constant.VAL_PRIV_KEY_SR_NAME));
        }
        Test.stopTest();
    }
}