# RuleEngine Method Checklist

> note: descriptions are not double-checked; discription are just genreated by the auto-completation.

## Labels
```
🟢 : Completed
🟡 : Progressing
🔴 : Planned
⚫ : Suspended
```

## Session Manager Methods

| Method Name               | Status | Description                                      |
|---------------------------|--------|--------------------------------------------------|
| `Properties()`            | 🟡     | Returns the properties of the session manager      |
| `StartSession()`          | 🟡     | Initializes a new session for the user           |
| `SyncSession()`           | 🟡     | Ends the current session and saves any necessary data |
| `StartTrustedSession()`   | 🔴     | Initializes a new trusted session for the user    |
| `SyncTrustedSession()`    | 🔴     | Ends the current trusted session and saves any necessary data |
| `CloseSession()`          | 🔴     | Closes the current session and releases resources  |

## Security Provider Methods

| Method Name               | Status | Caller | Description                                      |
|---------------------------|--------|--------|--------------------------------------------------|
| `DeleteSP()`              | 🔴     | SP     | Deletes the security provider itself |
| `CreateTable()`           | 🔴     | SP     | Creates a new table in the security provider |
| `Delete()`                | 🔴     | Object | Deletes the object upon which this method was invoked |
| `CreateRow()`             | 🔴     | Table  | Inserts one or multiple rows into a table |
| `DeleteRow()`             | 🔴     | Table  | Deletes table rows |
| `Get()`                   | 🟡     | Ta&Obj | Fetches the values of selected table cells |
| `Set()`                   | 🟡     | Ta&Obj | Changes the values of selected table cells |
| `Next()`                  | 🟡     | Next   | Iterates through an object table |
| `GetFreeSpace()`          | 🔴     | SP     | Enables the host to retrieve the number of rows that MAY be additionally created in each table |
| `GetFreeRows()`           | 🔴     | Object | Enables the host to retrieve the number of rows that MAY be additionally created in a table |
| `DeleteMethod()`          | 🔴     | Meta-  | Removes the indicated SP/method, table/method, or object/method access control association from the AccessControl table |
| `Authenticate()`          | 🟡     | SP     | Explicitly authenticates an authority within a session, |
| `GetACL()`                | 🔴     | Meta-  | Retrieves the contents of an access control association’s ACL, which are stored in the AccessControl table. |
| `AddACE()`                | 🔴     | Meta-  | Adds an ACE object uidref to the ACL column of an existing SP/method, table/method, or object/method access control association, which is a row in the AccessControl table. |
| `RemoveACE()`             | 🔴     | Meta-  | Removes an ACE object uidref from the ACL column of an existing SP/method,
table/method, or object/method access control association, which are rows in the AccessControl table. |
| `GenKey()`                | 🟡     | Object | Creates keys |
| `GetPackage()`            | 🔴     | Object | Retrieves key material from a credential table in a secure manner |
| `SetPackage()`            | 🔴     | Object | Sets the key material columns of a credential with key material that is sent securely to the TPer |


activate
revert
revertSP
random