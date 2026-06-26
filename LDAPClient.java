import java.io.*;
import java.net.*;
import java.util.Scanner;

public class LDAPClient {
    private static final byte TAG_INTEGER = 0x02;
    private static final byte TAG_OCTET_STRING = 0x04;
    private static final byte TAG_SEQUENCE = 0x30;
    private static final byte TAG_APP_BIND_REQ = 0x60;
    private static final byte TAG_APP_BIND_RESP = 0x61;
    private static final byte TAG_APP_UNBIND_REQ = 0x42;
    private static final byte TAG_APP_SEARCH_REQ = 0x63;
    private static final byte TAG_APP_SEARCH_RES_ENTRY = 0x64;
    private static final byte TAG_APP_SEARCH_RES_DONE = 0x65;
    private static final byte TAG_APP_SEARCH_REF = 0x73;
    private static final byte TAG_CTX_0 = (byte) 0x80; // auth
    private static final byte TAG_FILTER_EQUAL = (byte) 0xa3; // equality match
    private static final byte TAG_FILTER_PRESENT = (byte) 0x87; // present filter
    private static final byte TAG_APP_MODIFY_REQ = 0x66;
    private static final byte TAG_APP_MODIFY_RESP = 0x67;
    private static final byte TAG_SET = 0x31;

    private static int msgID = 1;
    private Socket socket;
    private OutputStream out;
    private InputStream in;

    public void connect(String host, int port) throws IOException {
        socket = new Socket(host, port);
        out = socket.getOutputStream();
        in = socket.getInputStream();
        System.out.println(" TCP connected to " + host + ":" + port);
    }

    public void disconnect() throws IOException {
        sendUnbind();
        socket.close();
        System.out.println(" TCP disconnected");
    }

    // BER encoding methods

    private byte[] encodeLength(int length) {
        if (length < 128) {
            return new byte[] { (byte) length };
        } else if (length < 256) {
            return new byte[] { (byte) 0x81, (byte) length };
        } else {
            return new byte[] {
                    (byte) 0x82,
                    (byte) (length >> 8),
                    (byte) (length & 0xFF)
            };
        }
    }

    private byte[] tlv(byte tag, byte[] value) {
        byte[] lengthBytes = encodeLength(value.length);
        byte[] res = new byte[1 + lengthBytes.length + value.length];
        res[0] = tag;
        System.arraycopy(lengthBytes, 0, res, 1, lengthBytes.length);
        System.arraycopy(value, 0, res, 1 + lengthBytes.length, value.length);
        return res;
    }

    private byte[] encodeInteger(int val) {
        return tlv(TAG_INTEGER, new byte[] { (byte) val });
    }

    private byte[] encodeOctetString(String str) {
        byte[] b = str.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        return tlv(TAG_OCTET_STRING, b);
    }

    private byte[] concat(byte[]... arr) {
        int tot = 0;
        for (byte[] a : arr)
            tot += a.length;
        byte[] res = new byte[tot];
        int pos = 0;
        for (byte[] a : arr) {
            System.arraycopy(a, 0, res, pos, a.length);
            pos += a.length;
        }
        return res;
    }

    private byte[] wrapLDAPmsg(int msgID, byte[] protocolOp) {
        byte[] id = encodeInteger(msgID);
        byte[] inn = concat(id, protocolOp);
        return tlv(TAG_SEQUENCE, inn);
    }

    // LDAP funcs

    public boolean anonymousBind() throws IOException {
        int id = msgID++;
        System.out.println("Anonymous bind");

        byte[] vers = encodeInteger(3);
        byte[] name = encodeOctetString(""); // DN field empty
        byte[] auth = tlv(TAG_CTX_0, new byte[0]); // empty auth field

        byte[] bindReqBody = concat(vers, name, auth);
        byte[] bindReq = tlv(TAG_APP_BIND_REQ, bindReqBody);
        byte[] msg = wrapLDAPmsg(id, bindReq);

        hexDump("Anonymous Bind Request", msg);
        out.write(msg);
        out.flush();

        byte[] res = readResponse();
        hexDump("Anonymous Bind Response", res);

        int resCode = extractBindResultCode(res);
        if (resCode == 0) {
            System.out.println("Bind successful");
            return true;
        } else {
            System.out.println("Bind failed with code: " + resCode + "authentication required");
            return false;
        }

    }

    public boolean bind(String dn, String password) throws IOException {
        int id = msgID++;
        System.out.println("[AUTH] Attempting simple (authenticated) bind as: " + dn);

        byte[] version = encodeInteger(3);
        byte[] name = encodeOctetString(dn);
        byte[] pwBytes = password.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] auth = tlv(TAG_CTX_0, pwBytes);

        byte[] bindReqBody = concat(version, name, auth);
        byte[] bindReq = tlv(TAG_APP_BIND_REQ, bindReqBody);
        byte[] message = wrapLDAPmsg(id, bindReq);

        hexDump("→ BindRequest", message);
        out.write(message);
        out.flush();

        byte[] response = readResponse();
        hexDump("← BindResponse", response);

        int resultCode = extractBindResultCode(response);
        if (resultCode == 0) {
            System.out.println("[AUTH] Authenticated bind succeeded.");
            return true;
        } else {
            System.out.println("[AUTH] Bind failed (resultCode=" + resultCode + ").");
            return false;
        }
    }

    private int extractBindResultCode(byte[] res) {
        int position = 2;
        position += 2 + (res[position + 1] & 0xFF); // skip msgID
        if (res[position] != TAG_APP_BIND_RESP) {
            return -1;
        }
        position += 2; // skip tag and length of bind response
        position += 1; // skip tag 0x0a
        position += 1; // skip length

        return res[position] & 0xFF; // return result code
    }

    public void sendUnbind() throws IOException { // notify server session is ending, no response by server
        int id = msgID++;
        System.out.println("Sending unbind request");
        byte[] unbindReq = new byte[] { TAG_APP_UNBIND_REQ, 0x00 };
        byte[] msg = wrapLDAPmsg(id, unbindReq);
        System.out.println("UnbindRequest (msgId" + id + ")");
        out.write(msg);
        out.flush();
    }

    public String searchByName(String baseDn, String planeName) throws IOException {
        int id = msgID++;

        byte[] attrDesc = encodeOctetString("cn");
        byte[] attrVal = encodeOctetString(planeName);
        byte[] filter = tlv(TAG_FILTER_EQUAL, concat(attrDesc, attrVal));

        byte[] attrList = tlv(TAG_SEQUENCE, encodeOctetString("description"));

        byte[] searchReqBody = concat(
                encodeOctetString(baseDn), // base DN
                new byte[] { 0x0a, 0x01, 0x01 },
                new byte[] { 0x0a, 0x01, 0x00 },
                encodeInteger(0), // size limit: no limit
                encodeInteger(0), // time limit: no limit
                new byte[] { 0x01, 0x01, 0x00 },
                filter, // filter
                attrList // attributes to return
        );

        byte[] searchReq = tlv(TAG_APP_SEARCH_REQ, searchReqBody);
        byte[] msg = wrapLDAPmsg(id, searchReq);

        System.out.println("\n[SEND] SearchRequest (msgID=" + id
                + ") filter=(cn=" + planeName + ")");
        out.write(msg);
        out.flush();

        return parseSearchResults(false);
    }

    public boolean modifySpeed(String dn, String newSpeed) throws IOException {
        int id = msgID++;

        byte[] valSet = tlv(TAG_SET, tlv(TAG_OCTET_STRING,
                newSpeed.getBytes(java.nio.charset.StandardCharsets.UTF_8)));

        byte[] partialAttr = tlv(TAG_SEQUENCE,
                concat(encodeOctetString("description"), valSet));

        byte[] operation = new byte[] { 0x0a, 0x01, 0x02 };

        byte[] change = tlv(TAG_SEQUENCE, concat(operation, partialAttr));

        byte[] changes = tlv(TAG_SEQUENCE, change);

        byte[] body = concat(encodeOctetString(dn), changes);
        byte[] modReq = tlv(TAG_APP_MODIFY_REQ, body);
        byte[] message = wrapLDAPmsg(id, modReq);

        System.out.println("\n[SEND] ModifyRequest (msgID=" + id + ") dn=" + dn);
        hexDump("→ ModifyRequest", message);
        out.write(message);
        out.flush();

        byte[] response = readResponse();
        hexDump("← ModifyResponse", response);

        int pos = 2;
        pos += 2 + (response[pos + 1] & 0xFF);

        pos += 2;
        pos += 2;

        int resultCode = response[pos] & 0xFF;

        if (resultCode == 0) {
            System.out.println("[RECV] ModifyResponse: success");
            return true;
        } else {
            System.out.println("[RECV] ModifyResponse: failed (resultCode=" + resultCode + ")");
            return false;
        }
    }

    public void listAllPlanes(String baseDN) throws IOException {
        int id = msgID++;

        byte[] attrBytes = "cn".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] filter = tlv(TAG_FILTER_PRESENT, attrBytes);

        byte[] attrList = tlv(TAG_SEQUENCE,
                concat(encodeOctetString("cn"), encodeOctetString("description")));

        byte[] searchReqBody = concat(
                encodeOctetString(baseDN), // base DN
                new byte[] { 0x0a, 0x01, 0x01 },
                new byte[] { 0x0a, 0x01, 0x00 },
                encodeInteger(0), // size limit: no limit
                encodeInteger(0), // time limit: no limit
                new byte[] { 0x01, 0x01, 0x00 },
                filter, // filter
                attrList // attributes to return
        );

        byte[] searchReq = tlv(TAG_APP_SEARCH_REQ, searchReqBody);
        byte[] msg = wrapLDAPmsg(id, searchReq);

        System.out.println("\n[SEND] SearchRequest (msgID=" + id
                + ") filter=(cn=*)");
        hexDump("SearchRequest", msg);
        out.write(msg);
        out.flush();

        System.out.println("\n ====ALL PLANES====");
        parseSearchResults(true);
    }

    private String parseSearchResults(boolean listMode) throws IOException {
        String speed = null;

        while (true) {
            byte[] response = readResponse();
            if (response == null || response.length == 0)
                break;

            int pos = 2;
            pos += 2 + (response[pos + 1] & 0xFF);

            byte protocolOpTag = response[pos];

            if (protocolOpTag == TAG_APP_SEARCH_RES_ENTRY) {
                hexDump("← SearchResultEntry", response);
                String dn = extractDN(response, pos);
                String val = extractAttribute(response, pos, "description");
                String cn = extractAttribute(response, pos, "cn");

                if (listMode) {
                    String name = (cn != null) ? cn : dn;
                    String spd = (val != null) ? val + " km/h" : "N/A";
                    System.out.printf("  %-20s → %s max speed%n", name, spd);
                } else {
                    System.out.println("[RECV] Entry DN: " + dn);
                    speed = val;
                }

            } else if (protocolOpTag == TAG_APP_SEARCH_RES_DONE) {
                hexDump("← SearchResultDone", response);
                int resultCode = response[pos + 2 + 1 + 1] & 0xFF;
                System.out.println("[RECV] SearchResultDone (resultCode=" + resultCode + ")");
                break;
            } else if (protocolOpTag == TAG_APP_SEARCH_REF) {
                hexDump("← SearchResultReference", response);
            } else {
                System.out.println("[WARN] Unknown protocol op: " + String.format("0x%02X%n", protocolOpTag));
                break;
            }
        }
        return speed;
    }

    private String extractDN(byte[] res, int start) {
        try {
            int pos = start + 1;
            pos++;
            pos++;
            int len = res[pos++] & 0xFF;
            return new String(res, pos, len, java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception e) {
            return "N/A";
        }
    }

    private String extractAttribute(byte[] res, int start, String attrName) {
        try {
            int pos = start + 1;
            int baseLen = res[pos++] & 0xFF;

            pos++;
            int len = res[pos++] & 0xFF;
            pos += len; // skip object name

            pos++;
            int list_length = res[pos++] & 0xFF;
            int endPos = pos + list_length;

            while (pos < endPos) {
                pos++;
                int attrLen = res[pos++] & 0xFF;
                int attrEnd = pos + attrLen;

                pos++;
                int nameLen = res[pos++] & 0xFF;
                String attrType = new String(res, pos, nameLen,
                        java.nio.charset.StandardCharsets.UTF_8);
                pos += nameLen;

                pos++;
                int setLen = res[pos++] & 0xFF;

                if (attrType.equalsIgnoreCase(attrName)) {
                    pos++;
                    int valLen = res[pos++] & 0xFF;
                    return new String(res, pos, valLen, java.nio.charset.StandardCharsets.UTF_8);
                }
                pos = attrEnd; // skip to next attribute

            }
        } catch (Exception e) {
            System.err.println("[PARSE ERROR] " + e.getMessage());
        }
        return null;

    }

    private byte[] readResponse() throws IOException {
        int tag = in.read();
        if (tag == -1)
            return null;

        int firstLenByte = in.read();
        int totalLen;
        int headerLen;

        if ((firstLenByte & 0x80) == 0) {
            totalLen = firstLenByte;
            headerLen = 2;
        } else {
            int numLenBytes = firstLenByte & 0x7F;
            totalLen = 0;
            for (int i = 0; i < numLenBytes; i++) {
                totalLen = (totalLen << 8) | (in.read() & 0xFF);
            }
            headerLen = 2 + numLenBytes;
        }

        byte[] payload = new byte[totalLen];
        int bytesRead = 0;
        while (bytesRead < totalLen) {
            int n = in.read(payload, bytesRead, totalLen - bytesRead);
            if (n == -1)
                break;
            bytesRead += n;
        }

        byte[] full = new byte[headerLen + totalLen];
        full[0] = (byte) tag;
        full[1] = (byte) firstLenByte;
        if (headerLen > 2) {
            int tmp = totalLen;
            for (int i = headerLen - 1; i >= 2; i--) {
                full[i] = (byte) (tmp & 0xFF);
                tmp >>= 8;
            }
        }
        System.arraycopy(payload, 0, full, headerLen, totalLen);
        return full;
    }

    private void hexDump(String label, byte[] data) {
        System.out.printf("[HEX] %s (%d bytes):%n", label, data.length);
        for (int i = 0; i < data.length; i++) {
            System.out.printf("%02X ", data[i]);
            if ((i + 1) % 16 == 0)
                System.out.println();
        }
        System.out.println();
    }
}