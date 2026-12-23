// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"container/list"
	"sync"

	"k8s.io/component-base/metrics"
	"k8s.io/component-base/metrics/legacyregistry"
)

var (
	verificationFailures = metrics.NewCounterVec(&metrics.CounterOpts{
		Namespace:      "valence",
		Subsystem:      "apiserver",
		Name:           "cbom_verification_failures_total",
		Help:           "CBOM artifacts that the server refused to serve, by reason.",
		StabilityLevel: metrics.ALPHA,
	}, []string{"reason"})
	registryErrors = metrics.NewCounter(&metrics.CounterOpts{
		Namespace:      "valence",
		Subsystem:      "apiserver",
		Name:           "registry_errors_total",
		Help:           "CBOM fetches that failed because the registry was unavailable, slow or refused the request.",
		StabilityLevel: metrics.ALPHA,
	})
	keyReloadFailures = metrics.NewCounter(&metrics.CounterOpts{
		Namespace:      "valence",
		Subsystem:      "apiserver",
		Name:           "key_reload_failures_total",
		Help:           "Reloads of the CBOM verification key file that failed. The server keeps the previous keys.",
		StabilityLevel: metrics.ALPHA,
	})
	cacheLookups = metrics.NewCounterVec(&metrics.CounterOpts{
		Namespace:      "valence",
		Subsystem:      "apiserver",
		Name:           "cbom_cache_lookups_total",
		Help:           "CBOM cache lookups, by result (hit or miss).",
		StabilityLevel: metrics.ALPHA,
	}, []string{"result"})
	cacheSize = metrics.NewGauge(&metrics.GaugeOpts{
		Namespace:      "valence",
		Subsystem:      "apiserver",
		Name:           "cbom_cache_bytes",
		Help:           "Bytes of verified CBOM documents in the cache.",
		StabilityLevel: metrics.ALPHA,
	})
)

func init() {
	legacyregistry.MustRegister(verificationFailures, registryErrors, keyReloadFailures, cacheLookups, cacheSize)
}

// docCache is an LRU cache of verified documents by manifest digest.
// Content addressing means that an entry never goes stale.
type docCache struct {
	mu    sync.Mutex
	max   int64
	size  int64
	order *list.List // front is most recent
	items map[string]*list.Element
}

type cacheEntry struct {
	key string
	doc *Document
}

func newDocCache(maxBytes int64) *docCache {
	return &docCache{max: maxBytes, order: list.New(), items: map[string]*list.Element{}}
}

func (c *docCache) get(key string) *Document {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[key]
	if !ok {
		return nil
	}
	c.order.MoveToFront(e)
	return e.Value.(*cacheEntry).doc
}

func (c *docCache) add(key string, d *Document) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.items[key]; ok || int64(len(d.Raw)) > c.max {
		return
	}
	c.items[key] = c.order.PushFront(&cacheEntry{key: key, doc: d})
	c.size += int64(len(d.Raw))
	for c.size > c.max {
		e := c.order.Back().Value.(*cacheEntry)
		c.order.Remove(c.order.Back())
		delete(c.items, e.key)
		c.size -= int64(len(e.doc.Raw))
	}
	cacheSize.Set(float64(c.size))
}

func (c *docCache) purge() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.order.Init()
	clear(c.items)
	c.size = 0
	cacheSize.Set(0)
}
