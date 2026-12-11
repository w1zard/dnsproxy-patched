package proxy

import (
	"encoding/binary"
	"hash/crc32"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newPersistTestCache returns a cache with persistence enabled at path.
func newPersistTestCache(t *testing.T, path string, optimistic bool) (c *cache) {
	t.Helper()

	c = newCache(&cacheConfig{
		size:             1 << 20,
		optimisticTTL:    testOptimisticTTL,
		optimisticMaxAge: testOptimisticMaxAge,
		withECS:          true,
		optimistic:       optimistic,
	})
	c.persistPath = path

	return c
}

func persistTestReq(name string) (req, resp *dns.Msg) {
	req = (&dns.Msg{}).SetQuestion(name, dns.TypeA)
	resp = (&dns.Msg{
		Answer: []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA,
				Class: dns.ClassINET, Ttl: 3600},
			A: net.IP{1, 2, 3, 4},
		}},
	}).SetReply(req)

	return req, resp
}

// packedWithExpiry crafts a packed entry expiring at the given time.
func packedWithExpiry(t *testing.T, name string, expire time.Time) (packed []byte) {
	t.Helper()

	_, resp := persistTestReq(name)
	item := &cacheItem{m: resp, u: testUpsAddr, ttl: 3600}
	packed = item.pack()
	binary.BigEndian.PutUint32(packed[:expTimeSz], uint32(expire.Unix()))

	return packed
}

func TestCachePersist_roundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache-dump.bin")
	c := newPersistTestCache(t, path, true)

	req, resp := persistTestReq("example.com.")
	c.set(req, resp, upstreamWithAddr, testLogger)

	subnet := &net.IPNet{IP: net.IP{117, 136, 111, 0},
		Mask: net.CIDRMask(24, 32)}
	req2, resp2 := persistTestReq("subnet.example.com.")
	c.setWithSubnet(req2, resp2, upstreamWithAddr, subnet, testLogger)

	n, err := c.dumpCache()
	require.NoError(t, err)
	assert.Equal(t, 2, n)

	// No temp file left behind.
	_, err = os.Stat(path + ".tmp")
	assert.True(t, os.IsNotExist(err))

	c2 := newPersistTestCache(t, path, true)
	assert.Equal(t, 2, c2.loadCache())

	ci, expired, _ := c2.get(req)
	require.NotNil(t, ci)
	assert.False(t, expired)
	require.Len(t, ci.m.Answer, 1)
	assert.Equal(t, "1.2.3.4", ci.m.Answer[0].(*dns.A).A.String())
	assert.Equal(t, testUpsAddr, ci.u)

	ci2, expired2, _ := c2.getWithSubnet(req2, subnet)
	require.NotNil(t, ci2)
	assert.False(t, expired2)

	// Loaded entries are in the shadow indexes, so a second dump
	// round-trips them again.
	n, err = c2.dumpCache()
	require.NoError(t, err)
	assert.Equal(t, 2, n)
}

func TestCachePersist_expiryFiltering(t *testing.T) {
	now := time.Now()
	testCases := []struct {
		name       string
		optimistic bool
		expire     time.Time
		wantLoaded int
	}{{
		name:       "fresh",
		optimistic: true,
		expire:     now.Add(time.Hour),
		wantLoaded: 1,
	}, {
		name:       "expired_within_optimistic_max_age",
		optimistic: true,
		expire:     now.Add(-time.Minute),
		wantLoaded: 1,
	}, {
		name:       "expired_beyond_optimistic_max_age",
		optimistic: true,
		expire:     now.Add(-testOptimisticMaxAge - time.Hour),
		wantLoaded: 0,
	}, {
		name:       "expired_optimistic_off",
		optimistic: false,
		expire:     now.Add(-time.Minute),
		wantLoaded: 0,
	}}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cache-dump.bin")
			c := newPersistTestCache(t, path, tc.optimistic)

			req, _ := persistTestReq("example.com.")
			packed := packedWithExpiry(t, "example.com.", tc.expire)
			key := msgToKey(req)
			c.items.Set(key, packed)
			c.shadow[string(key)] = packed

			_, err := c.dumpCache()
			require.NoError(t, err)

			c2 := newPersistTestCache(t, path, tc.optimistic)
			assert.Equal(t, tc.wantLoaded, c2.loadCache())
		})
	}
}

func TestCachePersist_corruptFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache-dump.bin")
	c := newPersistTestCache(t, path, true)
	req, resp := persistTestReq("example.com.")
	c.set(req, resp, upstreamWithAddr, testLogger)
	_, err := c.dumpCache()
	require.NoError(t, err)

	good, err := os.ReadFile(path)
	require.NoError(t, err)

	flip := func(b []byte, i int) (out []byte) {
		out = append([]byte{}, b...)
		out[i] ^= 0xff

		return out
	}

	// flipFixCRC flips a byte and recomputes the CRC, so only the
	// specific header check under test can reject the file.
	flipFixCRC := func(b []byte, i int) (out []byte) {
		out = flip(b, i)
		body := out[:len(out)-4]
		binary.BigEndian.PutUint32(out[len(out)-4:],
			crc32.ChecksumIEEE(body))

		return out
	}

	testCases := []struct {
		name string
		data []byte
	}{
		{"missing", nil},
		{"empty", []byte{}},
		{"bad_magic", flipFixCRC(good, 0)},
		{"bad_version", flipFixCRC(good, len(cachePersistMagic))},
		{"corrupt_body_crc", flip(good, len(good)/2)},
		{"truncated", good[:len(good)/2]},
		{"garbage", []byte("not a cache dump at all, just text......")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "cache-dump.bin")
			if tc.data != nil {
				require.NoError(t, os.WriteFile(p, tc.data, 0o600))
			}

			c2 := newPersistTestCache(t, p, true)
			assert.Equal(t, 0, c2.loadCache())
		})
	}
}

func TestCachePersist_disabled(t *testing.T) {
	c := newCache(&cacheConfig{size: 1 << 20, withECS: true})
	require.Empty(t, c.persistPath)

	req, resp := persistTestReq("example.com.")
	c.set(req, resp, upstreamWithAddr, testLogger)
	assert.Empty(t, c.shadow)

	n, err := c.dumpCache()
	require.NoError(t, err)
	assert.Equal(t, 0, n)
	assert.Equal(t, 0, c.loadCache())
}

func TestCachePersist_shadowSync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache-dump.bin")
	c := newPersistTestCache(t, path, true)

	req, resp := persistTestReq("example.com.")
	c.set(req, resp, upstreamWithAddr, testLogger)
	assert.Len(t, c.shadow, 1)
	assert.True(t, c.shadowDirty)

	// Clear empties the shadow index too.
	c.clearItems()
	assert.Empty(t, c.shadow)

	// Re-add, then simulate a dead entry being deleted by get.
	c.set(req, resp, upstreamWithAddr, testLogger)
	dead := packedWithExpiry(t, "example.com.",
		time.Now().Add(-testOptimisticMaxAge-time.Hour))
	key := msgToKey(req)
	c.items.Set(key, dead)
	c.shadow[string(key)] = dead

	ci, _, _ := c.get(req)
	assert.Nil(t, ci)
	_, inShadow := c.shadow[string(key)]
	assert.False(t, inShadow)
}

func TestCachePersist_dumpPrunesDead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache-dump.bin")
	c := newPersistTestCache(t, path, true)

	req, resp := persistTestReq("fresh.example.com.")
	c.set(req, resp, upstreamWithAddr, testLogger)

	deadReq, _ := persistTestReq("dead.example.com.")
	dead := packedWithExpiry(t, "dead.example.com.",
		time.Now().Add(-testOptimisticMaxAge-time.Hour))
	c.shadow[string(msgToKey(deadReq))] = dead
	assert.Len(t, c.shadow, 2)

	n, err := c.dumpCache()
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Len(t, c.shadow, 1)
	assert.False(t, c.shadowDirty)
}

func TestCachePersist_smallCacheGated(t *testing.T) {
	t.Setenv(cachePersistEnv, "/tmp/should-not-be-used.bin")

	small := newCache(&cacheConfig{size: 4096, withECS: true})
	assert.Empty(t, small.persistPath)

	big := newCache(&cacheConfig{size: 32 << 20, withECS: true})
	assert.Equal(t, "/tmp/should-not-be-used.bin", big.persistPath)
}
