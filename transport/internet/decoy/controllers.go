package decoy

// DialControllers returns the dialer controllers that hop probe sockets must go
// through (Android: VPN protect). The internet package replaces it.
var DialControllers = func() []Controller { return nil }
