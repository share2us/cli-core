package clicore

import (
	"sync"
	"testing"
)

// ScanBytesForSecrets is called from several goroutines at once (the CLI daemon's guard, hosted
// sessions, uploads). gitleaks' default-config loader keeps global state, so this must stay race-free
// and keep finding the same secret every time. Run with -race.
func TestScanBytesForSecretsIsSafeConcurrently(t *testing.T) {
	content := []byte("aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n")
	var wg sync.WaitGroup
	errs := make(chan string, 64)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 3; j++ {
				res, err := ScanBytesForSecrets(content, SecretScanOptions{})
				if err != nil {
					errs <- err.Error()
					return
				}
				if len(res.Findings) == 0 {
					errs <- "no finding"
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
}
