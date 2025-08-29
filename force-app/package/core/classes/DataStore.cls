/**
 * @author         Justus van den Berg (jfwberg@gmail.com)
 * @date           January 2025
 * @copyright       (jfwberg@gmail.com)
 * @license        MIT (See LICENSE file in the project root)
 * @description    Interface for all classes connecting to a data store
 */
public interface DataStore {

    /**
     * @description Method to get the record name for a given key
     * @param       kid The key to get the record name for
     * @return      The name hash of the record
     */
    String  getRecordName(String kid);


    /**
     * @description Method to get the record value for a given key
     * @param       kid The key to get the record name for
     * @return      The value of the record
     */
    String  getRecordValue(String kid);


    /**
     * @description Method to upsert a record
     * @param       kid The key to get the record name for
     * @param       value The value to set the record to
     */
    void    upsertRecord(String kid, String value);


    /**
     * @description Method to delete a record
     * @param       kid The key to get the record name for
     */
    void    deleteRecord(String kid);


    /**
     * @description Method with the logic to generate a record
     * @param       kid   The key to get the record name for
     * @param       value The value of the record
     * @return      The generated record
     */
    SObject generateRecord(String kid, String value);
}