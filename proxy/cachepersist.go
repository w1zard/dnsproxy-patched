package proxy

// Cache persistence (local patch, 2026-12-11).
//
// The in-memory cache is dumped to disk periodically and on shutdown,
// and reloaded at startup, so a container restart no longer forces a
// cold-cache rebuild through rate-limited public upstreams.
//
// Enabled only when the AGH_CACHE_PERSIST_PATH environment variable is
// set; otherwise every function here is a no-op and behavior is
// identical to upstream.  Entries keep their packed form (absolute
// expiry timestamp + DNS message + upstream address, see cacheItem.pack),
// so expiry and optimistic-cache semantics survive the round trip
// unchanged.  A shadow index (key -> packed) mirrors both LRUs because
// glcache.Cache exposes no iteration.

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"time"
)

const (
	cachePersistEnv     = "AGH_CACHE_PERSIST_PATH"
	cachePersistMagic   = "AGHCACHE"
	cachePersistVersion = 1
	cachePersistPeriod  = 60 * time.Second
)

func cachePersistPath() (path string) {
	return os.Getenv(cachePersistEnv)
}

// cachePersistMinSize gates persistence to the main proxy cache.
// AdGuardHome also creates an internal proxy (PTR/updater lookups)
// with a 4 KiB cache; if it shared the dump file, its periodic dump
// would clobber the main cache dump with a handful of entries.
const cachePersistMinSize = 1 << 20

func cachePersistPathForSize(size int) (path string) {
	if size < cachePersistMinSize {
		return ""
	}

	return cachePersistPath()
}

// shadowSet records a packed entry in the shadow index.  subnet selects
// the ECS-subnet index.
func (c *cache) shadowSet(subnet bool, key, packed []byte) {
	if c.persistPath == "" {
		return
	}

	c.shadowMu.Lock()
	defer c.shadowMu.Unlock()

	if subnet {
		c.shadowSubnet[string(key)] = packed
	} else {
		c.shadow[string(key)] = packed
	}

	c.shadowDirty = true
}

// shadowDel drops a key from the shadow index.
func (c *cache) shadowDel(subnet bool, key []byte) {
	if c.persistPath == "" {
		return
	}

	c.shadowMu.Lock()
	defer c.shadowMu.Unlock()

	if subnet {
		delete(c.shadowSubnet, string(key))
	} else {
		delete(c.shadow, string(key))
	}

	c.shadowDirty = true
}

// shadowClear empties one shadow index.
func (c *cache) shadowClear(subnet bool) {
	if c.persistPath == "" {
		return
	}

	c.shadowMu.Lock()
	defer c.shadowMu.Unlock()

	if subnet {
		c.shadowSubnet = map[string][]byte{}
	} else {
		c.shadow = map[string][]byte{}
	}

	c.shadowDirty = true
}

// entryExpiredBeyondUse reports whether a packed entry is past the
// point unpackItem would ever return it: expiry plus optimistic max
// age (or plain expiry when optimistic caching is off).
func (c *cache) entryExpiredBeyondUse(packed []byte, now time.Time) (dead bool) {
	if len(packed) < expTimeSz {
		return true
	}

	expire := time.Unix(int64(binary.BigEndian.Uint32(packed[:expTimeSz])), 0)
	if !c.optimistic {
		return now.After(expire)
	}

	return now.After(expire.Add(c.optimisticMaxAge))
}

// dumpCache serializes both shadow indexes to the persist path
// atomically (write temp file, fsync, rename).  Dead entries are
// pruned from the shadow indexes as a side effect.
func (c *cache) dumpCache() (n int, err error) {
	if c.persistPath == "" {
		return 0, nil
	}

	now := time.Now()

	c.shadowMu.Lock()
	var buf bytes.Buffer
	buf.WriteString(cachePersistMagic)
	buf.WriteByte(cachePersistVersion)
	_ = binary.Write(&buf, binary.BigEndian, uint32(now.Unix()))

	writeIndex := func(id byte, idx map[string][]byte) {
		for k, packed := range idx {
			if c.entryExpiredBeyondUse(packed, now) {
				delete(idx, k)

				continue
			}

			buf.WriteByte(id)
			_ = binary.Write(&buf, binary.BigEndian, uint16(len(k)))
			buf.WriteString(k)
			_ = binary.Write(&buf, binary.BigEndian, uint16(len(packed)))
			buf.Write(packed)
			n++
		}
	}
	writeIndex(0, c.shadow)
	writeIndex(1, c.shadowSubnet)
	c.shadowDirty = false
	c.shadowMu.Unlock()

	_ = binary.Write(&buf, binary.BigEndian, crc32.ChecksumIEEE(buf.Bytes()))

	tmp := c.persistPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}

	if _, err = f.Write(buf.Bytes()); err != nil {
		_ = f.Close()

		return 0, err
	}

	if err = f.Sync(); err != nil {
		_ = f.Close()

		return 0, err
	}

	if err = f.Close(); err != nil {
		return 0, err
	}

	if err = os.Rename(tmp, c.persistPath); err != nil {
		return 0, err
	}

	// Best-effort directory fsync so the rename itself is durable.
	if dir, derr := os.Open(filepath.Dir(c.persistPath)); derr == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}

	return n, nil
}

// loadCache restores a dump file into both LRUs and shadow indexes.
// Any problem (missing file, bad magic, CRC mismatch, truncation)
// results in a cold start with zero entries, never an error that
// could block startup.
func (c *cache) loadCache() (n int) {
	if c.persistPath == "" {
		return 0
	}

	data, err := os.ReadFile(c.persistPath)
	if err != nil || len(data) < len(cachePersistMagic)+1+4+4 {
		return 0
	}

	body, sum := data[:len(data)-4], binary.BigEndian.Uint32(data[len(data)-4:])
	if crc32.ChecksumIEEE(body) != sum {
		return 0
	}

	r := bytes.NewReader(body)
	magic := make([]byte, len(cachePersistMagic))
	if _, err = r.Read(magic); err != nil || string(magic) != cachePersistMagic {
		return 0
	}

	version, err := r.ReadByte()
	if err != nil || version != cachePersistVersion {
		return 0
	}

	var created uint32
	if err = binary.Read(r, binary.BigEndian, &created); err != nil {
		return 0
	}

	now := time.Now()

	for r.Len() > 0 {
		id, err := r.ReadByte()
		if err != nil {
			break
		}

		var keyLen, valLen uint16
		if err = binary.Read(r, binary.BigEndian, &keyLen); err != nil {
			break
		}

		key := make([]byte, keyLen)
		if _, err = r.Read(key); err != nil {
			break
		}

		if err = binary.Read(r, binary.BigEndian, &valLen); err != nil {
			break
		}

		packed := make([]byte, valLen)
		if _, err = r.Read(packed); err != nil {
			break
		}

		if c.entryExpiredBeyondUse(packed, now) {
			continue
		}

		switch id {
		case 0:
			c.items.Set(key, packed)
			c.shadow[string(key)] = packed
		case 1:
			if c.itemsWithSubnet == nil {
				continue
			}

			c.itemsWithSubnet.Set(key, packed)
			c.shadowSubnet[string(key)] = packed
		default:
			continue
		}

		n++
	}

	return n
}

// persistLoop dumps the cache every cachePersistPeriod while dirty.
// It runs for the lifetime of the process; shutdown dumping is
// handled separately in Proxy.Shutdown.
func (p *Proxy) persistLoop() {
	ticker := time.NewTicker(cachePersistPeriod)
	defer ticker.Stop()

	for range ticker.C {
		p.cache.shadowMu.Lock()
		dirty := p.cache.shadowDirty
		p.cache.shadowMu.Unlock()

		if !dirty {
			continue
		}

		if n, err := p.cache.dumpCache(); err != nil {
			p.logger.Warn("cache persist dump failed", "err", err)
		} else {
			p.logger.Debug("cache persist dump", "entries", n)
		}
	}
}
