# Test fixtures

Throwaway certificates and keys for the TLS tests. The `.key` files are private keys made for
these tests only. They protect nothing, are never used outside this directory, and are public on
purpose so the tests can load them. Never reuse them, and never trust these certificates outside
a test.
