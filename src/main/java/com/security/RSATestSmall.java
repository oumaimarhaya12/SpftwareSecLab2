package com.security;

import java.math.BigInteger;

public class RSATestSmall {

    public static void main(String[] args) {

        BigInteger p = BigInteger.valueOf(3);
        BigInteger q = BigInteger.valueOf(11);
        BigInteger e = BigInteger.valueOf(7);
        BigInteger d = BigInteger.valueOf(3);
        BigInteger m = BigInteger.valueOf(2);

        BigInteger n = p.multiply(q);

        // Encryption
        BigInteger c = m.modPow(e, n);
        System.out.println("Encrypted message c = " + c); // should be 29

        // Naive decryption
        BigInteger decryptedNaive = c.modPow(d, n);
        System.out.println("Decrypted (naive) m = " + decryptedNaive); // should be 2

        // CRT decryption
        BigInteger dp = d.mod(p.subtract(BigInteger.ONE));
        BigInteger dq = d.mod(q.subtract(BigInteger.ONE));

        BigInteger m1 = c.modPow(dp, p);
        BigInteger m2 = c.modPow(dq, q);

        BigInteger qInv = q.modInverse(p);

        BigInteger h = (m1.subtract(m2)).multiply(qInv).mod(p);
        BigInteger decryptedCRT = m2.add(q.multiply(h));

        System.out.println("Decrypted (CRT) m = " + decryptedCRT); // should be 2
    }
}
