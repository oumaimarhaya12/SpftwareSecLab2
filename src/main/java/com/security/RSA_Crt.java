package com.security;
import java.math.BigInteger;

import static sun.util.calendar.CalendarUtils.mod;

public class RSA_Crt {
    private static final BigInteger ONE = BigInteger.ONE;
 public static BigInteger encrypt(BigInteger m,BigInteger e,BigInteger n){
     return m.modPow(e,n);
 }
 public static BigInteger decryptNaive(BigInteger c,BigInteger d,BigInteger n){
     return c.modPow(d,n);
 }
    public static BigInteger decryptCRT(BigInteger c, BigInteger d,
                                        BigInteger p, BigInteger q) {
        BigInteger dp = d.mod(p.subtract(ONE));
        BigInteger dq = d.mod(q.subtract(ONE));
        BigInteger m1=c.modPow(dp,p);
        BigInteger m2=c.modPow(dq,q);
        BigInteger qInv=q.modInverse(p);

        BigInteger h = (m1.subtract(m2)).multiply(qInv).mod(p);

        return m2.add(q.multiply(h));

    }
    public static void main(String[] args) {

        // ===== Paramètres du lab =====
        BigInteger p = new BigInteger(
                "7009901119237540153166992088986870177594652510473735815635840306740501410376643909640764256674058947616724016300310765409456441977758596911723249283937197"
        );

        BigInteger q = new BigInteger(
                "7743357958933101121310166557796229745132745260298280594335913301639629191546362039082227475431682698790513081600563438273291285281604571920053537018981049"
        );

        BigInteger n = p.multiply(q);

        BigInteger e = new BigInteger("65537");

        BigInteger d = new BigInteger(
                "44002579676240763009907597491186227121294449090371055288402472933701115090818494849406919753651999758059696221357008720146029871934593759813039566228654072029413973307823546451511226633904390671101709004526156729804600161479433529085925236558224838316859954607234192910391785608644468760862540816486176263425"
        );

        BigInteger c = new BigInteger(
                "53225800084071216098178875526835928977645168209393840646158191510544702554127585695166661716403505481233708075713768694627175105031139124399238092914213521262987681268158889953229858397012161704664448008984804553984340701075479729156414143920240799525285031657888400781411300725099851810163394907801518381341"
        );

        // ===== Déchiffrement naïf =====
        long startNaive = System.nanoTime();
        BigInteger mNaive = decryptNaive(c, d, n);
        long endNaive = System.nanoTime();

        // ===== Déchiffrement CRT =====
        long startCRT = System.nanoTime();
        BigInteger mCRT = decryptCRT(c, d, p, q);
        long endCRT = System.nanoTime();

        // ===== Résultats =====
        System.out.println("Message déchiffré (Naïf) : " + mNaive);
        System.out.println("Message déchiffré (CRT)   : " + mCRT);

        System.out.println("\nTemps déchiffrement naïf : "
                + (endNaive - startNaive) + " ns");



        System.out.println("Temps déchiffrement CRT   : "
                + (endCRT - startCRT) + " ns");
    }

}
