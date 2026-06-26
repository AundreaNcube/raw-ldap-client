import java.io.*;
import java.util.Scanner;

public class Main {

    public static void main(String[] args) throws IOException {
        String host = "127.0.0.1";
        int port = 389;
        String baseDN = "ou=Planes,dc=planes,dc=local";
        String bindDN = "cn=admin,dc=planes,dc=local";

        Scanner scanner = new Scanner(System.in);

        System.out.print("Enter LDAP bind password: ");
        String bindPW = scanner.nextLine();

        LDAPClient client = new LDAPClient();

        try {
            client.connect(host, port);

            client.anonymousBind();

            if (!client.bind(bindDN, bindPW)) {
                System.err.println("Authenticated bind failed. Exiting.");
                return;
            }

            while (true) {
                System.out.println("\n── Menu ─────────────────────────────────────");
                System.out.println("  1. Look up a plane's maximum speed");
                System.out.println("  2. List all planes (wildcard search)");
                System.out.println("  3. Update a plane's speed");
                System.out.println("  4. Exit");
                System.out.print("Choice: ");
                String choice = scanner.nextLine().trim();

                if (choice.equals("1")) {
                    System.out.print("Enter plane name: ");
                    String planeName = scanner.nextLine().trim();
                    String speed = client.searchByName(baseDN, planeName);

                    System.out.println("\n==== Result =====");
                    if (speed != null) {
                        System.out.println("Plane        : " + planeName);
                        System.out.println("Maximum speed: " + speed + " km/h");
                    } else {
                        System.out.println("No entry found for: " + planeName);
                    }

                } else if (choice.equals("2")) {
                    client.listAllPlanes(baseDN);

                } else if (choice.equals("3")) {
                    System.out.print("Enter plane name (full DN, e.g. cn=Concorde,ou=Planes,dc=planes,dc=local): ");
                    String dn = scanner.nextLine().trim();
                    System.out.print("Enter new maximum speed (km/h): ");
                    String newSpeed = scanner.nextLine().trim();
                    client.modifySpeed(dn, newSpeed);

                } else if (choice.equals("4")) {
                    break;

                } else {
                    System.out.println("Invalid choice.");
                }
            }

        } finally {
            client.disconnect();
        }
    }
}