# HelloID-Conn-Prov-Target-ValueCare-DigitaleAssistent

> [!IMPORTANT]
> This repository contains the connector and configuration code only. The implementer is responsible to acquire the connection details such as username, password, certificate, etc. You might even need to sign a contract or agreement with the supplier before implementing this connector. Please contact the client's application manager to coordinate the connector requirements.

<p align="center">
  <img src="">
</p>

## Table of contents

- [HelloID-Conn-Prov-Target-ValueCare-DigitaleAssistent](#helloid-conn-prov-target-valuecare-digitaleassistent)
  - [Table of contents](#table-of-contents)
  - [Introduction](#introduction)
  - [Supported features](#supported-features)
    - [⚠️ Governance Reconciliation Resolutions](#️-governance-reconciliation-resolutions)
  - [Getting started](#getting-started)
    - [HelloID Icon URL](#helloid-icon-url)
    - [Requirements](#requirements)
    - [Connection settings](#connection-settings)
    - [Correlation configuration](#correlation-configuration)
    - [Field mapping](#field-mapping)
    - [Account Reference](#account-reference)
  - [Remarks](#remarks)
    - [Access is controlled by the SSO, not by SCIM](#access-is-controlled-by-the-sso-not-by-scim)
    - [Accounts are created with active set to false](#accounts-are-created-with-active-set-to-false)
    - [userName is the shared key with the SSO](#username-is-the-shared-key-with-the-sso)
    - [Delete is a hard delete](#delete-is-a-hard-delete)
    - [E-mail address](#e-mail-address)
    - [Entitlement import: Enabled is always false](#entitlement-import-enabled-is-always-false)
  - [Development resources](#development-resources)
    - [API endpoints](#api-endpoints)
    - [API documentation](#api-documentation)
  - [Getting help](#getting-help)
  - [HelloID docs](#helloid-docs)

## Introduction

_HelloID-Conn-Prov-Target-ValueCare-DigitaleAssistent_ is a _target_ connector. _ValueCare Digitale Assistent_ provides a SCIM 2.0 interface (RFC 7643 and RFC 7644) that allows you to programmatically manage users and their group memberships.

## Supported features

The following features are available:

| Feature                                   | Supported | Actions                 | Remarks                                                                  |
| ----------------------------------------- | --------- | ----------------------- | ------------------------------------------------------------------------ |
| **Account Lifecycle**                     | ✅         | Create, Update, Delete  | Enable and disable are not supported: access is controlled by the SSO.  |
| **Permissions**                           | ✅         | Retrieve, Grant, Revoke | Static                                                                   |
| **Resources**                             | ❌         | -                       |                                                                          |
| **Entitlement Import: Accounts**          | ✅         | -                       | `Enabled` is always `false`, see [Remarks](#entitlement-import-enabled-is-always-false). |
| **Entitlement Import: Permissions**       | ✅         | -                       |                                                                          |
| **Governance Reconciliation Resolutions** | ✅⚠️        | -                       | See below.                                                               |

### ⚠️ Governance Reconciliation Resolutions

The resolutions _Delete account_ and _Remove permission_ are supported. _Disable account_ is not, because the connector has no disable script.

## Getting started

### HelloID Icon URL

URL of the icon used for the HelloID Provisioning target system.

```
https://raw.githubusercontent.com/Tools4everBV/HelloID-Conn-Prov-Target-ValueCare-DigitaleAssistent/refs/heads/main/Icon.png
```

### Requirements

- **OAuth client**:<br>
  A client ID and client secret for the Keycloak realm of the SCIM interface, with the client credentials grant enabled. The supplier provides the client; the customer manages the credentials.
- **IP whitelisting**:<br>
  The supplier whitelists the IP addresses that call the API. Make sure the IP addresses of the HelloID agent in use (cloud or on-premises) are whitelisted.
- **Microsoft Active Directory target system**:<br>
  The `userName` and `email` fields are taken from the Microsoft Active Directory target system (`userPrincipalName` and `mail`). Share these account fields with this target system (_Store in account data_ on the Active Directory system) and make sure the Active Directory account is created before this account.
- **Groups in the application**:<br>
  The groups (roles and other authorizations) must already exist in the application. The connector reads them and manages their members; it does not create groups.

### Connection settings

The following settings are required to connect to the API.

| Setting      | Description                                                                                     | Mandatory |
| ------------ | ----------------------------------------------------------------------------------------------- | --------- |
| ClientId     | The OAuth client ID to connect to the API                                                       | Yes       |
| ClientSecret | The OAuth client secret to connect to the API                                                   | Yes       |
| BaseUrl      | The URL of the Keycloak realm, for example: `https://<valuecare-host>/auth/realms/<realm-name>` | Yes       |


### Correlation configuration

The correlation configuration is used to specify which properties will be used to match an existing account within _ValueCare Digitale Assistent_ to a person in _HelloID_.

| Setting                   | Value                                                      |
| ------------------------- | ---------------------------------------------------------- |
| Enable correlation        | `True`                                                     |
| Person correlation field  | The person field that holds the user principal name (UPN) |
| Account correlation field | `userName`                                                 |


> [!TIP]
> _For more information on correlation, please refer to our correlation [documentation](https://docs.helloid.com/en/provisioning/target-systems/powershell-v2-target-systems/correlation.html) pages_.

### Field mapping

The field mapping can be imported by using the _fieldMapping.json_ file.


### Account Reference

The account reference is populated with the property `id` property from _ValueCare Digitale Assistent_.

## Remarks

### Access is controlled by the SSO, not by SCIM

The SCIM connector and the SSO each have their own role:

- **The SSO** controls access to the application: a user with an active Active Directory account can log in, otherwise not. The SSO can also create the user account itself (just-in-time provisioning) when the user logs in before HelloID created the account.
- **The SCIM connector** creates the user account (or links the one the SSO created), manages the group memberships and deletes the account.

Because of this, the connector does not enable or disable accounts: blocking access is done by disabling the Active Directory account. The SCIM `active` attribute does not determine access.

### Accounts are created with active set to false

Following the HelloID convention that accounts are always created disabled, the create action sends `active: false`. Since `active` does not determine access (see above), this does not block the user. The connector does not change `active` afterwards.

### userName is the shared key with the SSO

`userName` (the UPN) links the SSO user and the SCIM user. Group memberships end up at the right user as long as `userName` matches the UPN the SSO uses. When the UPN changes in Active Directory, the update action changes `userName` too.

### Delete is a hard delete

The delete action removes the SCIM user data (`DELETE /Users/{id}`); access through the SSO is not changed by it. Schedule the delete a set period after the employee leaves, with the business rules. On a return to service, both linking an existing account and creating a new one with the same `userName` work.


### E-mail address

The connector manages one e-mail address, sent as the primary address. An update sends and replaces the primary email address only. Any other address on the user might be removed as a consequence.

### Entitlement import: Enabled is always false

The SCIM `active` attribute does not reflect access to the application, so the account import does not take `Enabled` from it and always returns `false`.


## Development resources

### API endpoints

The following endpoints are used by the connector

| Endpoint                              | HTTP Method         | Description                                               |
| ------------------------------------- | ------------------- | --------------------------------------------------------- |
| /protocol/openid-connect/token        | POST                | Retrieve an access token                                  |
| /scim/v2/Users                        | GET, POST           | Correlate (filter), import (paged) and create users       |
| /scim/v2/Users/{id}                   | GET, PATCH, DELETE  | Retrieve, update and delete a user; read its groups      |
| /scim/v2/Groups                       | GET                 | Retrieve the groups and their members (paged)             |
| /scim/v2/Groups/{id}                  | PATCH               | Add or remove a group member                              |

List requests are paged with `startIndex` and `count` (100) until `totalResults` is reached.

### API documentation

There is no public API documentation. The interface follows SCIM 2.0: [RFC 7643](https://datatracker.ietf.org/doc/html/rfc7643) (schema) and [RFC 7644](https://datatracker.ietf.org/doc/html/rfc7644) (protocol).

## Getting help

> [!TIP]
> _For more information on how to configure a HelloID PowerShell connector, please refer to our [documentation](https://docs.helloid.com/en/provisioning/target-systems/powershell-v2-target-systems.html) pages_.

## HelloID docs

The official HelloID documentation can be found at: https://docs.helloid.com/
