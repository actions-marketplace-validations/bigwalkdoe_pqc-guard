// Negative fixture: comments/strings mentioning crypto APIs must not be flagged.
public class Decoys {
    // RSA, ECDSA and DSA appear in this comment only.
    static final String DOC = "RSA key generation and ECDSA signatures are classical";
    static final String HELP = "Use ML-KEM-768 (FIPS 203) or ML-DSA-65 (FIPS 204)";

    public static void main(String[] args) {
        System.out.println(DOC);
        System.out.println(HELP);
    }
}
