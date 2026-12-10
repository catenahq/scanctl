package pinline

import (
	"errors"
	"testing"
)

func TestRetryCallsAFailedCallOnceMore(t *testing.T) {
	for name, tc := range map[string]struct {
		fails, wantCalls int
		wantErr          bool
	}{
		"a call that works":         {0, 1, false},
		"a call that fails once":    {1, 2, false},
		"a call that keeps failing": {5, 2, true},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			err := retry(func() error {
				calls++
				if calls <= tc.fails {
					return errors.New("registry down")
				}
				return nil
			})
			if calls != tc.wantCalls || (err != nil) != tc.wantErr {
				t.Errorf("calls = %d, err = %v; want %d call(s), error %v", calls, err, tc.wantCalls, tc.wantErr)
			}
		})
	}
}
