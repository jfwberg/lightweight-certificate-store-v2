/**
 * @author      Justus van den Berg (jfwberg@gmail.com)
 * @date        January 2025
 * @copyright    (jfwberg@gmail.com)
 * @license     MIT (See LICENSE file in the project root)
 * @description Test class for the Encryption class
 */
@IsTest
@SuppressWarnings('PMD.ApexAssertionsShouldIncludeMessage,PMD.ApexUnitTestClassShouldHaveAsserts')
private with sharing class EncryptionTest {

    // Create the user for the test
    private static final User ADMIN_USER  = utl.Tst.createRunAsUser(
        utl.Tst.MINIMUM_ACCESS_PROFILE,
        Constant.VAL_PERM_SET_ADMIN_NAME
    );


    /**
     * @description Method to test the delete encryption kid method
     */
    @IsTest
    static void testDeleteEncryptionKey(){
        Test.startTest();
        System.runAs(ADMIN_USER){
            // Create a new API encryption kid
            Encryption.setApiEncryptionKey(null);

            // After setting the value we should have 1 record of each
            Integer numberOfSecretStoreRecords    = [SELECT count() FROM Secret_Store__c];
            Integer numberOfEncryptionKeyRecords= [SELECT count() FROM Encryption_Key_Store__c];

            // Let check it
            Assert.areEqual(0, numberOfSecretStoreRecords,  'Expected no certificate store records to exist');
            Assert.areEqual(1, numberOfEncryptionKeyRecords,'Expected one encryption kid records to exist');

            // Delete the encryption kid
            Encryption.deleteApiEncryptionKey();

            // After setting the value we should have 1 record of each
            numberOfSecretStoreRecords    = [SELECT count() FROM Secret_Store__c];
            numberOfEncryptionKeyRecords= [SELECT count() FROM Encryption_Key_Store__c];

            // Let check it
            Assert.areEqual(0, numberOfSecretStoreRecords, 'Expected no secret records to exist');
            Assert.areEqual(0, numberOfSecretStoreRecords, 'Expected no encryption kid records to exist');

            // Test the validation of a value that is too long
            try{
                utl.Tst.addForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
                Encryption.deleteApiEncryptionKey();

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                // Validate the exception message
                utl.Tst.assertExceptionMessage(
                    Constant.MSG_DELETE_ENCRYPTION_KEY_ERROR,
                    utl.Tst.getForcedExceptionMessage(),
                    e
                );

                // It's important to reset the value because during the next test things might fail unexpectedly
                utl.Tst.removeForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
            }
            Test.stopTest();
        }
    }


    /**
     * @description Method to test the setting of the encryption kid
     */
    @IsTest
    static void testSetEncryptionKey(){
        Test.startTest();
        System.runAs(ADMIN_USER){
            // Set a custom encryption kid (only use in certain circumstances)
            Encryption.setApiEncryptionKey('AKu1nX01VaqdsZqlZQsufgBOMxp6MYgHHWvrKcYMQDg=');

            // Validate the custom encryptin kid is set properly
            Assert.areEqual(
                'AKu1nX01VaqdsZqlZQsufgBOMxp6MYgHHWvrKcYMQDg=',
                EncryptionKeyStore.getRecordValue(Constant.VAL_API_KID),
                'Expected encryption kid to be our custom set value'
            );

            // Test the validation of a value that is too long
            try{
                utl.Tst.addForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
                Encryption.resetApiEncryptionKey();

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){
                utl.Tst.assertExceptionMessage(
                    Constant.MSG_RESET_ENCRYPTION_KEY_ERROR,
                    utl.Tst.getForcedExceptionMessage(),
                    e
                );
                utl.Tst.removeForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
            }
        }
        Test.stopTest();
    }


    @IsTest
    static void testDecryptionQuiddityException(){
        Test.startTest();
        System.runAs(ADMIN_USER){


            try{
                // Force an exception
                utl.Tst.addForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);

                // Execute method
                Encryption.getApiEncryptionKey();

                // Validate test validity, this code should not be reached
                utl.Tst.assertExceptionHasBeenThrow();

            }catch(Exception e){

                // Assert the expected message with actual message on the response
                utl.Tst.assertExceptionMessage(
                    Constant.MSG_RESET_ENCRYPTION_KEY_ERROR,
                    utl.Tst.getForcedExceptionMessage(),
                    e
                );
            }

            // Remove the forced exception
            utl.Tst.removeForcedException(Constant.VAL_CATCH_BLOCK_EXCEPTION);
        }
        Test.stopTest();
    }
}