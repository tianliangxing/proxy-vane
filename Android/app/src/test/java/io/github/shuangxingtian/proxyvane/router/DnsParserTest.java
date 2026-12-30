package io.github.shuangxingtian.proxyvane.router;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import org.junit.Test;

public class DnsParserTest {
    private static final byte[] RESPONSE = {
        0x12, 0x34, (byte) 0x81, (byte) 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
        3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
        (byte) 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, (byte) 184, (byte) 216, 34
    };

    @Test
    public void readsNameAndAddress() {
        DnsParser.Answer answer = DnsParser.parse(RESPONSE, RESPONSE.length);
        assertEquals("www.example.com", answer.domain);
        assertEquals(1, answer.addresses.size());
        assertArrayEquals(new byte[] {93, (byte) 184, (byte) 216, 34}, answer.addresses.get(0));
    }

    @Test
    public void truncatedPacketsAreRejectedOrEmpty() {
        for (int length = 0; length < RESPONSE.length; length++) {
            DnsParser.Answer answer = DnsParser.parse(RESPONSE, length);
            if (answer != null) {
                assertEquals(0, answer.addresses.size());
            }
        }
        assertNull(DnsParser.parse(new byte[4], 4));
    }

    @Test
    public void pointerLoopTerminates() {
        byte[] loop = {0, 1, (byte) 0x81, (byte) 0x80, 0, 1, 0, 0, 0, 0, 0, 0, (byte) 0xC0, 12, 0, 1, 0, 1};
        assertNull(DnsParser.parse(loop, loop.length));
    }

    @Test
    public void rejectsBadFlagsLoopbackAndUnrelatedOwners() {
        byte[] query = RESPONSE.clone();
        query[2] = 0x01; // QR=0
        assertNull(DnsParser.parse(query, query.length));
        DnsParser.Query parsedQ = DnsParser.parseQuery(query, query.length);
        assertEquals(0x1234, parsedQ.txid);
        assertEquals("www.example.com", parsedQ.domain);

        byte[] nx = RESPONSE.clone();
        nx[3] = (byte) 0x83; // RCODE=3
        assertNull(DnsParser.parse(nx, nx.length));

        byte[] opcode = RESPONSE.clone();
        opcode[2] = (byte) 0x89; // OPCODE=1
        assertNull(DnsParser.parse(opcode, opcode.length));

        byte[] loopback = RESPONSE.clone();
        loopback[loopback.length - 4] = 127;
        loopback[loopback.length - 3] = 0;
        loopback[loopback.length - 2] = 0;
        loopback[loopback.length - 1] = 1;
        assertNull(DnsParser.parse(loopback, loopback.length));

        byte[] unrelated = {
            0x12, 0x34, (byte) 0x81, (byte) 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
            4, 'g', 'o', 'o', 'd', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
            4, 'e', 'v', 'i', 'l', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4
        };
        assertNull(DnsParser.parse(unrelated, unrelated.length));
    }

    @Test
    public void twoPhaseTtlAndOutOfOrderCname() {
        // TTL=0 must not be cached
        byte[] ttl0 = RESPONSE.clone();
        ttl0[ttl0.length - 7] = 0;
        assertNull(DnsParser.parse(ttl0, ttl0.length));

        // Short TTL=5 preserved verbatim (never raised to 30)
        byte[] ttl5 = RESPONSE.clone();
        ttl5[ttl5.length - 7] = 5;
        DnsParser.Answer shortAns = DnsParser.parse(ttl5, ttl5.length);
        assertEquals(5, shortAns.minTtlSeconds);
        assertEquals(5, shortAns.records.get(0).ttlSeconds);

        // Truncated RR#2 aborts entire packet (RR#1 not returned)
        byte[] trunc = new byte[RESPONSE.length + 13];
        System.arraycopy(RESPONSE, 0, trunc, 0, RESPONSE.length);
        trunc[7] = 2; // ANCOUNT=2
        trunc[RESPONSE.length] = (byte) 0xC0;
        trunc[RESPONSE.length + 1] = 0x0C;
        trunc[RESPONSE.length + 3] = 1; // TYPE=A
        trunc[RESPONSE.length + 5] = 1; // CLASS=IN
        trunc[RESPONSE.length + 11] = 4; // RDLENGTH=4, but only one data byte is present
        assertNull(DnsParser.parse(trunc, trunc.length));

        // QTYPE=AAAA carrying an A record rejected
        byte[] wrongType = RESPONSE.clone();
        int qtypeOff = 12 + 1 + 3 + 1 + 7 + 1 + 3 + 1;
        wrongType[qtypeOff] = 0;
        wrongType[qtypeOff + 1] = 28;
        assertNull(DnsParser.parse(wrongType, wrongType.length));

        // Out-of-order 2-hop CNAME with hop1 TTL=5 < A TTL=60
        byte[] ooo = {
            0x22, 0x33, (byte) 0x81, (byte) 0x80, 0, 1, 0, 3, 0, 0, 0, 0,
            3, 'o', 'o', 'o', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
            4, 'h', 'o', 'p', '2', 3, 'n', 'e', 't', 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, (byte) 203, 0, 113, 24,
            4, 'h', 'o', 'p', '1', 3, 'n', 'e', 't', 0, 0, 5, 0, 1, 0, 0, 0, 60, 0, 10, 4, 'h', 'o', 'p', '2', 3, 'n', 'e', 't', 0,
            (byte) 0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 5, 0, 10, 4, 'h', 'o', 'p', '1', 3, 'n', 'e', 't', 0
        };
        DnsParser.Answer oooAns = DnsParser.parse(ooo, ooo.length);
        assertEquals("ooo.example.com", oooAns.domain);
        assertEquals(5, oooAns.minTtlSeconds);
        assertArrayEquals(new byte[] {(byte) 203, 0, 113, 24}, oooAns.addresses.get(0));

        // DnsMap honors TTL=0 and per-entry expiry
        DnsMap map = new DnsMap();
        map.recordAt("zero.test", oooAns.addresses, 1000L, 0L);
        assertEquals(0, map.domains("203.0.113.24", 1000L).size());
        map.recordAt("short.test", oooAns.addresses, 1000L, 5L);
        assertEquals(1, map.domains("203.0.113.24", 5999L).size());
        assertEquals(0, map.domains("203.0.113.24", 6000L).size());
    }
}
