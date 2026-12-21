//go:build !unix

package fakedns

type noStore struct{}

var mapStore noStore

func (noStore) load() []mapEntry               { return nil }
func (noStore) append(pool, domain, ip string) {}
