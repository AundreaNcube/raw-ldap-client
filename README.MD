# Raw LDAP Client

## Overview
A raw LDAP client (designed as part of computer networks module as part of the University of Pretoria) implemented in Java that communicates directly with an OpenLDAP server over TCP port 389. All LDAP messages are  constructed and parsed using BER (Basic Encoding Rules) encoding as in RFC 4511. all communication is handled through raw socket byte functions.

## Directory Information Tree
The DIT stores information about aircraft assets under the `Planes` organisational unit. Each entry stores the aircraft's maximum speed in km/h in the `description` attribute.

```
dc=planes,dc=local
└── ou=Planes
    ├── cn=Boeing 747        (988 km/h)
    ├── cn=Concorde          (2700 km/h)
    └── cn=Airbus A380       (903 km/h)
```

## To run the client:

### Start the server
```bash
sudo service slapd start
```

### Compile and run
```bash
javac LDAPClient.java Main.java
java Main
```
You'll be prompted to enter the LDAP bind password (for `cn=admin,dc=planes,dc=local`) interactively — it is not stored in the code.

## Features
The client performs the following operations:
1. Anonymous bind attempt
2. Search for all entries under `ou=Planes,dc=planes,dc=local`
3. Authenticated simple bind
4. Modify/replace operation
5. BER multi-byte length encoding

## Functionality

The client presents a menu after successfully binding:

1. Look up a plane's maximum speed
2. List all planes (wildcard search)
3. Update a plane's speed
4. Exit

**Option 1** — Enter a plane name (e.g. `Boeing 747`) to query its maximum speed using an equalityMatch filter.

**Option 2** — Lists all planes using a present filter `(cn=*)`, returning all entries in the OU.

**Option 3** — Updates a plane's speed using a ModifyRequest with a replace operation. Enter the full DN e.g. `cn=Concorde,ou=Planes,dc=planes,dc=local` or `cn=Boeing 747,ou=Planes,dc=planes,dc=local` or `cn=Airbus A380,ou=Planes,dc=planes,dc=local`.

**Option 4** — Sends an UnbindRequest and closes the TCP connection.

---
