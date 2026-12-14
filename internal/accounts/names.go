package accounts

import "strings"

// Names in the private zone (service-publication.md §5.3). A device's
// host name is DEVICE.ACCOUNT: the device's name is a single label, so
// the name's first label is the device, the rest the account. Account
// and device names keep their own, wider, rules; those not in DNS form
// have no host name.

func dnsLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range []byte(s) {
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// dnsAccount returns an account name's DNS form, lowercased, and whether
// it is one: dot-separated DNS labels.
func dnsAccount(name string) (string, bool) {
	l := strings.ToLower(name)
	for _, label := range strings.Split(l, ".") {
		if !dnsLabel(label) {
			return "", false
		}
	}
	return l, true
}

// DeviceHostName is the name a device's tunnel address has under the
// private zone: DEVICE.ACCOUNT, lowercased. It reports false for a
// device or account name that is not in DNS form: a device name must
// lowercase to one DNS label of at most MaxNameLen bytes.
func DeviceHostName(account, device string) (string, bool) {
	d := strings.ToLower(device)
	a, ok := dnsAccount(account)
	if !ok || len(d) > MaxNameLen || !dnsLabel(d) {
		return "", false
	}
	return d + "." + a, true
}
