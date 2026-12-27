package fpe_test

// Wycheproof AES-FF1 vector suite (22 vendored files, 3,230 test groups,
// 57,246 tests).
//
// The files under testdata/wycheproof are unmodified copies of
// C2SP/wycheproof testvectors_v1/aes_ff1_*_test.json at commit
// 3fa63dd0344abb611f1fb1d77e119938603ea230. This suite:
//
//   - verifies SHA256SUMS, the directory listing, and the strict JSON schema
//     (unknown fields, schemas, group types, result values, and flags fail);
//   - asserts the exact aggregate and per-file counts;
//   - runs every representable case against the public API with the strict
//     SP 800-38G Rev.1 Second Public Draft domain floor radix^n >= 1,000,000;
//   - classifies (without calling the []uint16 API) the 2,187 list-schema
//     InvalidPlaintext cases whose plaintext contains a digit outside
//     uint16 (-1 or 65536).
//
// No case is silently skipped: executed + unrepresentable == 57,246.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	fpe "github.com/FachengG/fpe/fpe"
)

const (
	v2DataDir = "testdata/wycheproof"

	v2WantFiles     = 22
	v2WantStrFiles  = 9
	v2WantListFiles = 13

	v2WantGroups     = 3230
	v2WantStrGroups  = 1356
	v2WantListGroups = 1874

	v2WantTests     = 57246
	v2WantStrTests  = 25679
	v2WantListTests = 31567

	v2WantValid   = 49240
	v2WantInvalid = 8006

	v2WantNormalValid = 49102
	v2WantSmallValid  = 138

	v2WantInvalidKeySize   = 110
	v2WantInvalidMsgSize   = 132
	v2WantInvalidPlainStr  = 3510
	v2WantInvalidPlainList = 2067
	v2WantUnrep            = 2187
	v2WantUnrepNeg         = 2127
	v2WantUnrepTooLarge    = 60

	v2WantExecuted = 55059 // v2WantTests - v2WantUnrep

	v2WantInvalidCTEmpty    = 272
	v2WantInvalidCTNonEmpty = 7734
	v2WantValidCTEmpty      = 0

	v2WantInvPlainCTEmpty    = 30
	v2WantInvPlainCTNonEmpty = 7734

	v2WantUnrepCTEmpty    = 25
	v2WantUnrepCTNonEmpty = 2162

	v2WantStrPlainEmptyCT = 1
	v2WantStrPlainDecrypt = 3509

	v2WantListPlainEmptyCT = 4
	v2WantListPlainDecrypt = 2063

	v2WantPlainDecryptTotal = 5572

	v2WantDuplicateCases = 25679
	v2WantUniqueCases    = 31567
)

// v2KnownFlagResult is the complete set of flags in the vendored files and
// the only result value each flag is allowed to carry. Any other flag or any
// other result (including "acceptable") is rejected during parsing.
var v2KnownFlagResult = map[string]string{
	"EdgeCasePrf":        "valid",
	"EdgeCaseState":      "valid",
	"LargeMessageSize":   "valid",
	"NormalMessageSize":  "valid",
	"SmallMessageSize":   "valid",
	"InvalidPlaintext":   "invalid",
	"InvalidMessageSize": "invalid",
	"InvalidKeySize":     "invalid",
}

var v2ExpectedFlagCounts = map[string]int{
	"EdgeCasePrf":        25516,
	"EdgeCaseState":      20736,
	"LargeMessageSize":   1554,
	"NormalMessageSize":  1296,
	"SmallMessageSize":   138,
	"InvalidPlaintext":   7764,
	"InvalidMessageSize": 132,
	"InvalidKeySize":     110,
}

type v2FileExpectation struct {
	groups  int
	tests   int
	valid   int
	invalid int
}

// v2ExpectedFiles records the per-file group/test/valid/invalid counts of the
// pinned upstream files.
var v2ExpectedFiles = map[string]v2FileExpectation{
	"aes_ff1_base10_test.json":     {161, 3845, 3312, 533},
	"aes_ff1_base16_test.json":     {146, 3872, 3357, 515},
	"aes_ff1_base26_test.json":     {149, 3076, 2651, 425},
	"aes_ff1_base32_test.json":     {152, 2868, 2461, 407},
	"aes_ff1_base36_test.json":     {155, 2854, 2465, 389},
	"aes_ff1_base45_test.json":     {152, 2421, 2050, 371},
	"aes_ff1_base62_test.json":     {146, 2474, 2139, 335},
	"aes_ff1_base64_test.json":     {146, 2417, 2082, 335},
	"aes_ff1_base85_test.json":     {149, 1852, 1553, 299},
	"aes_ff1_radix10_test.json":    {161, 3845, 3312, 533},
	"aes_ff1_radix16_test.json":    {146, 3872, 3357, 515},
	"aes_ff1_radix26_test.json":    {149, 3076, 2651, 425},
	"aes_ff1_radix32_test.json":    {152, 2868, 2461, 407},
	"aes_ff1_radix36_test.json":    {155, 2854, 2465, 389},
	"aes_ff1_radix45_test.json":    {152, 2421, 2050, 371},
	"aes_ff1_radix62_test.json":    {146, 2474, 2139, 335},
	"aes_ff1_radix64_test.json":    {146, 2417, 2082, 335},
	"aes_ff1_radix85_test.json":    {149, 1852, 1553, 299},
	"aes_ff1_radix255_test.json":   {137, 1853, 1590, 263},
	"aes_ff1_radix256_test.json":   {137, 2021, 1758, 263},
	"aes_ff1_radix65535_test.json": {122, 965, 834, 131},
	"aes_ff1_radix65536_test.json": {122, 1049, 918, 131},
}

// --- JSON schema types ------------------------------------------------------

type v2Note struct {
	BugType     string `json:"bugType"`
	Description string `json:"description"`
}

type v2Source struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type v2Top struct {
	Algorithm     string            `json:"algorithm"`
	NumberOfTests int               `json:"numberOfTests"`
	Header        []string          `json:"header"`
	Notes         map[string]v2Note `json:"notes"`
	Schema        string            `json:"schema"`
	TestGroups    []json.RawMessage `json:"testGroups"`
}

type v2StrTest struct {
	TcID    int      `json:"tcId"`
	Comment string   `json:"comment"`
	Flags   []string `json:"flags"`
	Key     string   `json:"key"`
	Tweak   string   `json:"tweak"`
	Msg     string   `json:"msg"`
	CT      string   `json:"ct"`
	Result  string   `json:"result"`
}

type v2ListTest struct {
	TcID    int      `json:"tcId"`
	Comment string   `json:"comment"`
	Flags   []string `json:"flags"`
	Key     string   `json:"key"`
	Tweak   string   `json:"tweak"`
	Msg     []int64  `json:"msg"`
	CT      []int64  `json:"ct"`
	Result  string   `json:"result"`
}

type v2StrGroup struct {
	Type     string      `json:"type"`
	KeySize  int         `json:"keySize"`
	MsgSize  int         `json:"msgSize"`
	Radix    int         `json:"radix"`
	Alphabet string      `json:"alphabet"`
	Source   v2Source    `json:"source"`
	Tests    []v2StrTest `json:"tests"`
}

type v2ListGroup struct {
	Type    string       `json:"type"`
	KeySize int          `json:"keySize"`
	MsgSize int          `json:"msgSize"`
	Radix   int          `json:"radix"`
	Source  v2Source     `json:"source"`
	Tests   []v2ListTest `json:"tests"`
}

type v2File struct {
	Name       string
	Algorithm  string
	Schema     string
	Header     []string
	Notes      map[string]v2Note
	IsStr      bool
	Declared   int
	StrGroups  []v2StrGroup
	ListGroups []v2ListGroup
	TestCount  int
	Valid      int
	Invalid    int
	Flags      map[string]int
}

// --- Parsing and schema validation -----------------------------------------

var (
	v2LoadOnce    sync.Once
	v2LoadedFiles []*v2File
	v2LoadErr     error
)

func v2LoadAll(t *testing.T) []*v2File {
	t.Helper()
	v2LoadOnce.Do(func() {
		v2LoadedFiles, v2LoadErr = v2LoadAllErr()
	})
	if v2LoadErr != nil {
		t.Fatalf("loading Wycheproof vectors: %v", v2LoadErr)
	}
	return v2LoadedFiles
}

func v2LoadAllErr() ([]*v2File, error) {
	paths, err := filepath.Glob(filepath.Join(v2DataDir, "aes_ff1_*_test.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	files := make([]*v2File, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		name := filepath.Base(path)
		f, err := v2ParseFile(name, data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		files = append(files, f)
	}
	return files, nil
}

func v2DecodeStrict(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("unexpected trailing JSON value")
		}
		return fmt.Errorf("trailing data: %w", err)
	}
	return nil
}

func v2DecodeHexLower(s string) ([]byte, error) {
	if s != strings.ToLower(s) {
		return nil, errors.New("hex string is not lowercase")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return b, nil
}

func v2CheckGroupCommon(gtype, wantType string, keySize, msgSize, radix int, src v2Source) error {
	if gtype != wantType {
		return fmt.Errorf("group type %q, want %q", gtype, wantType)
	}
	if keySize < 0 {
		return fmt.Errorf("negative keySize %d", keySize)
	}
	if msgSize < 0 {
		return fmt.Errorf("negative msgSize %d", msgSize)
	}
	if radix < 2 || radix > 65536 {
		return fmt.Errorf("radix %d outside [2, 65536]", radix)
	}
	if src.Name != "google-wycheproof" || src.Version != "0.9rc5" {
		return fmt.Errorf("unexpected source %+v", src)
	}
	return nil
}

type v2TestMeta struct {
	tcID         int
	flags        []string
	keyHex       string
	tweakHex     string
	result       string
	msgLen       int
	ctLen        int
	groupMsgSize int
	groupKeySize int
}

func v2CheckTestMeta(m v2TestMeta) error {
	if len(m.flags) != 1 {
		return fmt.Errorf("tcId %d: %d flags, want exactly 1", m.tcID, len(m.flags))
	}
	flag := m.flags[0]
	wantResult, known := v2KnownFlagResult[flag]
	if !known {
		return fmt.Errorf("tcId %d: unknown flag %q", m.tcID, flag)
	}
	if m.result != "valid" && m.result != "invalid" {
		return fmt.Errorf("tcId %d: unknown result %q", m.tcID, m.result)
	}
	if m.result != wantResult {
		return fmt.Errorf("tcId %d: flag %s has result %q, want %q", m.tcID, flag, m.result, wantResult)
	}
	if m.msgLen != m.groupMsgSize {
		return fmt.Errorf("tcId %d: message length %d != group msgSize %d", m.tcID, m.msgLen, m.groupMsgSize)
	}
	if m.ctLen > 0 && m.ctLen != m.msgLen {
		return fmt.Errorf("tcId %d: ct length %d != message length %d", m.tcID, m.ctLen, m.msgLen)
	}
	if wantResult == "valid" && m.ctLen == 0 {
		return fmt.Errorf("tcId %d: valid case has empty ct", m.tcID)
	}
	key, err := v2DecodeHexLower(m.keyHex)
	if err != nil {
		return fmt.Errorf("tcId %d: key hex: %w", m.tcID, err)
	}
	if len(key)*8 != m.groupKeySize {
		return fmt.Errorf("tcId %d: key length %d bits != group keySize %d", m.tcID, len(key)*8, m.groupKeySize)
	}
	if _, err := v2DecodeHexLower(m.tweakHex); err != nil {
		return fmt.Errorf("tcId %d: tweak hex: %w", m.tcID, err)
	}
	validKeyLen := len(key) == 16 || len(key) == 24 || len(key) == 32
	if flag == "InvalidKeySize" {
		if validKeyLen {
			return fmt.Errorf("tcId %d: InvalidKeySize case has valid key length %d", m.tcID, len(key))
		}
		if m.groupKeySize == 128 || m.groupKeySize == 192 || m.groupKeySize == 256 {
			return fmt.Errorf("tcId %d: InvalidKeySize group has keySize %d", m.tcID, m.groupKeySize)
		}
	} else if !validKeyLen {
		return fmt.Errorf("tcId %d: non-InvalidKeySize case has key length %d", m.tcID, len(key))
	}
	switch flag {
	case "InvalidMessageSize":
		if m.msgLen != 0 && m.msgLen != 1 {
			return fmt.Errorf("tcId %d: InvalidMessageSize length %d, want 0 or 1", m.tcID, m.msgLen)
		}
	default:
		if wantResult == "valid" && m.msgLen < 2 {
			return fmt.Errorf("tcId %d: valid case length %d < 2", m.tcID, m.msgLen)
		}
	}
	return nil
}

func v2ParseFile(name string, data []byte) (*v2File, error) {
	var top v2Top
	if err := v2DecodeStrict(data, &top); err != nil {
		return nil, fmt.Errorf("decoding JSON: %w", err)
	}
	if top.Algorithm != "AES-FF1" {
		return nil, fmt.Errorf("algorithm %q, want AES-FF1", top.Algorithm)
	}
	var expectStr bool
	switch {
	case strings.HasPrefix(name, "aes_ff1_base"):
		expectStr = true
	case strings.HasPrefix(name, "aes_ff1_radix"):
		expectStr = false
	default:
		return nil, errors.New("unexpected file name")
	}
	switch top.Schema {
	case "fpe_str_test_schema.json":
		if !expectStr {
			return nil, fmt.Errorf("schema %q in a radix (list) file", top.Schema)
		}
	case "fpe_list_test_schema.json":
		if expectStr {
			return nil, fmt.Errorf("schema %q in a base (str) file", top.Schema)
		}
	default:
		return nil, fmt.Errorf("unknown schema %q", top.Schema)
	}
	if len(top.Header) == 0 {
		return nil, errors.New("empty header")
	}
	for _, h := range top.Header {
		if strings.TrimSpace(h) == "" {
			return nil, errors.New("blank header entry")
		}
	}
	if len(top.Notes) == 0 {
		return nil, errors.New("empty notes")
	}
	for k, note := range top.Notes {
		if _, ok := v2KnownFlagResult[k]; !ok {
			return nil, fmt.Errorf("unknown notes key %q", k)
		}
		if note.BugType == "" || note.Description == "" {
			return nil, fmt.Errorf("incomplete notes[%q]", k)
		}
	}
	if len(top.TestGroups) == 0 {
		return nil, errors.New("no testGroups")
	}
	f := &v2File{
		Name:      name,
		Algorithm: top.Algorithm,
		Schema:    top.Schema,
		Header:    top.Header,
		Notes:     top.Notes,
		IsStr:     expectStr,
		Declared:  top.NumberOfTests,
		Flags:     make(map[string]int),
	}
	nextID := 1
	for gi, raw := range top.TestGroups {
		var probe struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(raw, &probe); err != nil {
			return nil, fmt.Errorf("group %d: %w", gi, err)
		}
		switch probe.Type {
		case "FpeStrTest":
			if !expectStr {
				return nil, fmt.Errorf("group %d: FpeStrTest in a list file", gi)
			}
			var g v2StrGroup
			if err := v2DecodeStrict(raw, &g); err != nil {
				return nil, fmt.Errorf("group %d: %w", gi, err)
			}
			if err := v2CheckGroupCommon(g.Type, "FpeStrTest", g.KeySize, g.MsgSize, g.Radix, g.Source); err != nil {
				return nil, fmt.Errorf("group %d: %w", gi, err)
			}
			if !utf8.ValidString(g.Alphabet) {
				return nil, fmt.Errorf("group %d: alphabet is not valid UTF-8", gi)
			}
			runes := []rune(g.Alphabet)
			if len(runes) != g.Radix {
				return nil, fmt.Errorf("group %d: alphabet has %d runes, radix is %d", gi, len(runes), g.Radix)
			}
			members := make(map[rune]struct{}, len(runes))
			for _, r := range runes {
				if _, dup := members[r]; dup {
					return nil, fmt.Errorf("group %d: duplicate rune %q in alphabet", gi, r)
				}
				members[r] = struct{}{}
			}
			if len(g.Tests) == 0 {
				return nil, fmt.Errorf("group %d: no tests", gi)
			}
			for ti := range g.Tests {
				tx := &g.Tests[ti]
				if tx.TcID != nextID {
					return nil, fmt.Errorf("tcId %d, want %d (tcIds must be contiguous from 1)", tx.TcID, nextID)
				}
				nextID++
				msgLen := utf8.RuneCountInString(tx.Msg)
				ctLen := utf8.RuneCountInString(tx.CT)
				if err := v2CheckTestMeta(v2TestMeta{
					tcID: tx.TcID, flags: tx.Flags, keyHex: tx.Key, tweakHex: tx.Tweak,
					result: tx.Result, msgLen: msgLen, ctLen: ctLen,
					groupMsgSize: g.MsgSize, groupKeySize: g.KeySize,
				}); err != nil {
					return nil, err
				}
				flag := tx.Flags[0]
				// For every flag except InvalidPlaintext and InvalidMessageSize,
				// msg and ct are over the group alphabet. (InvalidMessageSize
				// length-1 messages may contain a rune outside the alphabet;
				// the length check precedes membership.)
				if flag != "InvalidPlaintext" && flag != "InvalidMessageSize" {
					for _, r := range tx.Msg {
						if _, ok := members[r]; !ok {
							return nil, fmt.Errorf("tcId %d: msg rune %q not in alphabet", tx.TcID, r)
						}
					}
					for _, r := range tx.CT {
						if _, ok := members[r]; !ok {
							return nil, fmt.Errorf("tcId %d: ct rune %q not in alphabet", tx.TcID, r)
						}
					}
				}
				f.TestCount++
				if tx.Result == "valid" {
					f.Valid++
				} else {
					f.Invalid++
				}
				f.Flags[flag]++
			}
			f.StrGroups = append(f.StrGroups, g)
		case "FpeListTest":
			if expectStr {
				return nil, fmt.Errorf("group %d: FpeListTest in a str file", gi)
			}
			var g v2ListGroup
			if err := v2DecodeStrict(raw, &g); err != nil {
				return nil, fmt.Errorf("group %d: %w", gi, err)
			}
			if err := v2CheckGroupCommon(g.Type, "FpeListTest", g.KeySize, g.MsgSize, g.Radix, g.Source); err != nil {
				return nil, fmt.Errorf("group %d: %w", gi, err)
			}
			if len(g.Tests) == 0 {
				return nil, fmt.Errorf("group %d: no tests", gi)
			}
			for ti := range g.Tests {
				tx := &g.Tests[ti]
				if tx.TcID != nextID {
					return nil, fmt.Errorf("tcId %d, want %d (tcIds must be contiguous from 1)", tx.TcID, nextID)
				}
				nextID++
				if err := v2CheckTestMeta(v2TestMeta{
					tcID: tx.TcID, flags: tx.Flags, keyHex: tx.Key, tweakHex: tx.Tweak,
					result: tx.Result, msgLen: len(tx.Msg), ctLen: len(tx.CT),
					groupMsgSize: g.MsgSize, groupKeySize: g.KeySize,
				}); err != nil {
					return nil, err
				}
				// Every list-schema ct in the vendored files is a valid
				// digit string in [0, radix). Every msg digit of a non-
				// InvalidPlaintext case is also in [0, radix).
				for _, d := range tx.CT {
					if d < 0 || d >= int64(g.Radix) {
						return nil, fmt.Errorf("tcId %d: ct digit %d outside [0,%d)", tx.TcID, d, g.Radix)
					}
				}
				if tx.Flags[0] != "InvalidPlaintext" {
					for _, d := range tx.Msg {
						if d < 0 || d >= int64(g.Radix) {
							return nil, fmt.Errorf("tcId %d: msg digit %d outside [0,%d)", tx.TcID, d, g.Radix)
						}
					}
				}
				f.TestCount++
				if tx.Result == "valid" {
					f.Valid++
				} else {
					f.Invalid++
				}
				f.Flags[tx.Flags[0]]++
			}
			f.ListGroups = append(f.ListGroups, g)
		default:
			return nil, fmt.Errorf("group %d: unknown or missing type %q", gi, probe.Type)
		}
	}
	if f.TestCount != top.NumberOfTests {
		return nil, fmt.Errorf("parsed %d tests, numberOfTests %d", f.TestCount, top.NumberOfTests)
	}
	for k := range top.Notes {
		if f.Flags[k] == 0 {
			return nil, fmt.Errorf("notes key %q is not used by any test", k)
		}
	}
	for k := range f.Flags {
		if _, ok := top.Notes[k]; !ok {
			return nil, fmt.Errorf("flag %q is missing from notes", k)
		}
	}
	return f, nil
}

// --- Small helpers ----------------------------------------------------------

func v2WantInt(t *testing.T, label string, got, want int) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %d, want %d", label, got, want)
	}
}

func v2IsFF1VectorName(name string) bool {
	if !strings.HasPrefix(name, "aes_ff1_") || !strings.HasSuffix(name, "_test.json") {
		return false
	}
	mid := strings.TrimSuffix(strings.TrimPrefix(name, "aes_ff1_"), "_test.json")
	switch {
	case strings.HasPrefix(mid, "base"):
		mid = strings.TrimPrefix(mid, "base")
	case strings.HasPrefix(mid, "radix"):
		mid = strings.TrimPrefix(mid, "radix")
	default:
		return false
	}
	if mid == "" {
		return false
	}
	for _, r := range mid {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func v2AllRunesIn(s string, set map[rune]struct{}) bool {
	for _, r := range s {
		if _, ok := set[r]; !ok {
			return false
		}
	}
	return true
}

func v2HasUnrepDigit(digits []int64) bool {
	for _, d := range digits {
		if d < 0 || d > 65535 {
			return true
		}
	}
	return false
}

func v2ToUint16(digits []int64) ([]uint16, bool) {
	out := make([]uint16, len(digits))
	for i, d := range digits {
		if d < 0 || d > 65535 {
			return nil, false
		}
		out[i] = uint16(d)
	}
	return out, true
}

func v2EqualU16(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func v2EqualI64(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// v2DomainAtLeast reports whether radix^n >= 1,000,000 without overflow.
func v2DomainAtLeast(radix, n int) bool {
	const limit = int64(1000000)
	if radix < 2 || n <= 0 {
		return false
	}
	prod := int64(1)
	r := int64(radix)
	for i := 0; i < n; i++ {
		prod *= r // prod < limit and r <= 65536, so no int64 overflow.
		if prod >= limit {
			return true
		}
	}
	return prod >= limit
}

func v2ShortStr(s string) string {
	r := []rune(s)
	if len(r) > 48 {
		return fmt.Sprintf("%q...(%d runes)", string(r[:48]), len(r))
	}
	return fmt.Sprintf("%q", s)
}

func v2ShortU16s(a []uint16) string {
	if len(a) > 16 {
		return fmt.Sprintf("%v...(%d symbols)", a[:16], len(a))
	}
	return fmt.Sprintf("%v", a)
}

func v2ShortI64s(a []int64) string {
	if len(a) > 16 {
		return fmt.Sprintf("%v...(%d symbols)", a[:16], len(a))
	}
	return fmt.Sprintf("%v", a)
}

// --- Integrity test ---------------------------------------------------------

func TestWycheproofV2Integrity(t *testing.T) {
	t.Run("SHA256SUMS", v2VerifyChecksums)

	files := v2LoadAll(t)
	if len(files) != v2WantFiles {
		t.Fatalf("loaded %d files, want %d", len(files), v2WantFiles)
	}
	byName := make(map[string]*v2File, len(files))
	for _, f := range files {
		if _, dup := byName[f.Name]; dup {
			t.Errorf("duplicate file %s", f.Name)
		}
		if _, ok := v2ExpectedFiles[f.Name]; !ok {
			t.Errorf("unexpected file %s", f.Name)
		}
		byName[f.Name] = f
	}

	// Per-file counts.
	for name, want := range v2ExpectedFiles {
		f, ok := byName[name]
		if !ok {
			t.Errorf("missing expected file %s", name)
			continue
		}
		groups := len(f.StrGroups) + len(f.ListGroups)
		v2WantInt(t, name+" groups", groups, want.groups)
		v2WantInt(t, name+" tests", f.TestCount, want.tests)
		v2WantInt(t, name+" declared numberOfTests", f.Declared, f.TestCount)
		v2WantInt(t, name+" valid", f.Valid, want.valid)
		v2WantInt(t, name+" invalid", f.Invalid, want.invalid)
		v2WantInt(t, name+" valid+invalid", f.Valid+f.Invalid, f.TestCount)
		wantStr := strings.HasPrefix(name, "aes_ff1_base")
		if f.IsStr != wantStr {
			t.Errorf("%s: IsStr=%v, want %v", name, f.IsStr, wantStr)
		}
		if len(f.Flags) == 0 || len(f.Notes) == 0 || len(f.Header) == 0 {
			t.Errorf("%s: missing flags/notes/header", name)
		}
	}

	// Aggregate structural counts.
	var (
		aggStrFiles, aggListFiles              int
		aggGroups, aggStrGroups, aggListGroups int
		aggTests, aggValid, aggInvalid         int
	)
	aggFlags := make(map[string]int)
	for _, f := range files {
		if f.IsStr {
			aggStrFiles++
			aggStrGroups += len(f.StrGroups)
		} else {
			aggListFiles++
			aggListGroups += len(f.ListGroups)
		}
		aggGroups += len(f.StrGroups) + len(f.ListGroups)
		aggTests += f.TestCount
		aggValid += f.Valid
		aggInvalid += f.Invalid
		for k, v := range f.Flags {
			aggFlags[k] += v
		}
	}
	v2WantInt(t, "files", len(files), v2WantFiles)
	v2WantInt(t, "str files", aggStrFiles, v2WantStrFiles)
	v2WantInt(t, "list files", aggListFiles, v2WantListFiles)
	v2WantInt(t, "groups", aggGroups, v2WantGroups)
	v2WantInt(t, "str groups", aggStrGroups, v2WantStrGroups)
	v2WantInt(t, "list groups", aggListGroups, v2WantListGroups)
	v2WantInt(t, "tests", aggTests, v2WantTests)
	v2WantInt(t, "valid", aggValid, v2WantValid)
	v2WantInt(t, "invalid", aggInvalid, v2WantInvalid)
	v2WantInt(t, "valid+invalid", aggValid+aggInvalid, aggTests)

	// Flags: one per test, 8 distinct, exact counts. "acceptable" is not a
	// permitted result value and was rejected during parsing.
	if len(aggFlags) != len(v2ExpectedFlagCounts) {
		keys := make([]string, 0, len(aggFlags))
		for k := range aggFlags {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		t.Errorf("distinct flags = %d (%v), want %d", len(aggFlags), keys, len(v2ExpectedFlagCounts))
	}
	flagSum := 0
	for flag, want := range v2ExpectedFlagCounts {
		v2WantInt(t, "flag "+flag, aggFlags[flag], want)
		flagSum += aggFlags[flag]
	}
	v2WantInt(t, "sum of flag counts", flagSum, aggTests)

	// Valid breakdown.
	v2WantInt(t, "valid normal (non-SmallMessageSize)", aggValid-aggFlags["SmallMessageSize"], v2WantNormalValid)
	v2WantInt(t, "valid SmallMessageSize", aggFlags["SmallMessageSize"], v2WantSmallValid)

	// Invalid breakdown.
	var (
		invKey, invMsg, invPlainStr int
		invPlainListRep, unrep      int
		unrepNeg, unrepTooLarge     int
	)
	for _, f := range files {
		if f.IsStr {
			for gi := range f.StrGroups {
				for ti := range f.StrGroups[gi].Tests {
					tx := &f.StrGroups[gi].Tests[ti]
					switch tx.Flags[0] {
					case "InvalidKeySize":
						invKey++
					case "InvalidMessageSize":
						invMsg++
					case "InvalidPlaintext":
						invPlainStr++
					}
				}
			}
			continue
		}
		for gi := range f.ListGroups {
			radix := f.ListGroups[gi].Radix
			for ti := range f.ListGroups[gi].Tests {
				tx := &f.ListGroups[gi].Tests[ti]
				switch tx.Flags[0] {
				case "InvalidKeySize":
					invKey++
				case "InvalidMessageSize":
					invMsg++
				case "InvalidPlaintext":
					neg, big, hasRadix := false, false, false
					for _, d := range tx.Msg {
						if d < 0 {
							neg = true
							if d != -1 {
								t.Errorf("%s tcId %d: negative invalid digit %d, want -1", f.Name, tx.TcID, d)
							}
						}
						if d > 65535 {
							big = true
							if d != 65536 {
								t.Errorf("%s tcId %d: digit %d > 65535, want 65536", f.Name, tx.TcID, d)
							}
						}
						if d == int64(radix) {
							hasRadix = true
						}
					}
					if neg || big {
						if neg && big {
							t.Errorf("%s tcId %d: unexpected mixed unrepresentable digits", f.Name, tx.TcID)
						}
						unrep++
						if neg {
							unrepNeg++
						}
						if big {
							unrepTooLarge++
						}
					} else {
						invPlainListRep++
						if !hasRadix {
							t.Errorf("%s tcId %d: representable InvalidPlaintext has no digit == radix %d", f.Name, tx.TcID, radix)
						}
					}
				}
			}
		}
	}
	v2WantInt(t, "invalid InvalidKeySize", invKey, v2WantInvalidKeySize)
	v2WantInt(t, "invalid InvalidMessageSize", invMsg, v2WantInvalidMsgSize)
	v2WantInt(t, "invalid InvalidPlaintext (str)", invPlainStr, v2WantInvalidPlainStr)
	v2WantInt(t, "invalid InvalidPlaintext (list representable)", invPlainListRep, v2WantInvalidPlainList)
	v2WantInt(t, "invalid InvalidPlaintext (unrepresentable)", unrep, v2WantUnrep)
	v2WantInt(t, "unrepresentable digits < 0 (-1)", unrepNeg, v2WantUnrepNeg)
	v2WantInt(t, "unrepresentable digits > 65535 (65536)", unrepTooLarge, v2WantUnrepTooLarge)
	v2WantInt(t, "invalid composition total", invKey+invMsg+invPlainStr+invPlainListRep+unrep, aggInvalid)

	t.Run("duplicate_pairs", func(t *testing.T) {
		v2CheckDuplicatePairs(t, files, byName)
	})

	t.Logf("Wycheproof v2 integrity: %d files, %d groups (%d str + %d list), %d tests (%d valid / %d invalid); flags=%v",
		aggStrFiles+aggListFiles, aggGroups, aggStrGroups, aggListGroups, aggTests, aggValid, aggInvalid, aggFlags)
	t.Logf("Wycheproof v2 invalid taxonomy: key=%d msg=%d plaintext-str=%d plaintext-list-rep=%d plaintext-unrep=%d (%d negative + %d >65535)",
		invKey, invMsg, invPlainStr, invPlainListRep, unrep, unrepNeg, unrepTooLarge)
}

func v2VerifyChecksums(t *testing.T) {
	t.Helper()
	sumsPath := filepath.Join(v2DataDir, "SHA256SUMS")
	data, err := os.ReadFile(sumsPath)
	if err != nil {
		t.Fatalf("reading %s: %v", sumsPath, err)
	}
	text := strings.TrimSuffix(string(data), "\n")
	lines := strings.Split(text, "\n")
	if len(lines) != v2WantFiles {
		t.Errorf("SHA256SUMS: %d lines, want %d", len(lines), v2WantFiles)
	}
	listed := make(map[string]string, len(lines))
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Errorf("SHA256SUMS line %d: %q, want \"<sha256>  <filename>\"", i+1, line)
			continue
		}
		sum, name := fields[0], fields[1]
		if len(sum) != 64 {
			t.Errorf("SHA256SUMS line %d: digest length %d, want 64", i+1, len(sum))
		}
		if sum != strings.ToLower(sum) {
			t.Errorf("SHA256SUMS line %d: digest is not lowercase", i+1)
		}
		if _, err := hex.DecodeString(sum); err != nil {
			t.Errorf("SHA256SUMS line %d: invalid hex digest: %v", i+1, err)
		}
		if !v2IsFF1VectorName(name) {
			t.Errorf("SHA256SUMS line %d: filename %q does not match aes_ff1_*_test.json", i+1, name)
		}
		if _, dup := listed[name]; dup {
			t.Errorf("SHA256SUMS: duplicate entry %q", name)
		}
		listed[name] = sum
	}
	if len(listed) != v2WantFiles {
		t.Errorf("SHA256SUMS: %d distinct entries, want %d", len(listed), v2WantFiles)
	}

	entries, err := os.ReadDir(v2DataDir)
	if err != nil {
		t.Fatalf("reading directory %s: %v", v2DataDir, err)
	}
	actual := make(map[string]bool)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if v2IsFF1VectorName(name) {
			actual[name] = true
			continue
		}
		if strings.HasSuffix(name, ".json") {
			t.Errorf("%s: unexpected JSON file %q not matching aes_ff1_*_test.json", v2DataDir, name)
		}
	}
	if len(actual) != v2WantFiles {
		t.Errorf("%s: %d files matching aes_ff1_*_test.json, want %d", v2DataDir, len(actual), v2WantFiles)
	}
	for name := range listed {
		if !actual[name] {
			t.Errorf("SHA256SUMS: listed file %q is missing from %s", name, v2DataDir)
		}
	}
	for name := range actual {
		if _, ok := listed[name]; !ok {
			t.Errorf("%s: JSON file %q is not listed in SHA256SUMS", v2DataDir, name)
		}
	}

	for name, want := range listed {
		path := filepath.Join(v2DataDir, name)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("reading %s: %v", path, err)
			continue
		}
		got := sha256.Sum256(b)
		if gotHex := hex.EncodeToString(got[:]); gotHex != want {
			t.Errorf("%s: SHA-256 %s, want %s", name, gotHex, want)
		}
	}
}

func v2CheckDuplicatePairs(t *testing.T, files []*v2File, byName map[string]*v2File) {
	t.Helper()
	type v2StrEntry struct {
		g  *v2StrGroup
		tx *v2StrTest
	}
	type v2ListEntry struct {
		g  *v2ListGroup
		tx *v2ListTest
	}
	pairs := 0
	dupCases := 0
	for _, f := range files {
		if !f.IsStr {
			continue
		}
		if !strings.HasPrefix(f.Name, "aes_ff1_base") {
			t.Errorf("%s: str file name does not start with aes_ff1_base", f.Name)
			continue
		}
		twinName := strings.Replace(f.Name, "aes_ff1_base", "aes_ff1_radix", 1)
		twin, ok := byName[twinName]
		if !ok {
			t.Errorf("%s: missing list twin %s", f.Name, twinName)
			continue
		}
		if twin.IsStr {
			t.Errorf("%s: twin %s is not a list file", f.Name, twinName)
			continue
		}
		pairs++
		sm := make(map[int]v2StrEntry)
		for gi := range f.StrGroups {
			g := &f.StrGroups[gi]
			for ti := range g.Tests {
				tx := &g.Tests[ti]
				if _, dup := sm[tx.TcID]; dup {
					t.Errorf("%s: duplicate tcId %d", f.Name, tx.TcID)
				}
				sm[tx.TcID] = v2StrEntry{g: g, tx: tx}
			}
		}
		lm := make(map[int]v2ListEntry)
		for gi := range twin.ListGroups {
			g := &twin.ListGroups[gi]
			for ti := range g.Tests {
				tx := &g.Tests[ti]
				if _, dup := lm[tx.TcID]; dup {
					t.Errorf("%s: duplicate tcId %d", twin.Name, tx.TcID)
				}
				lm[tx.TcID] = v2ListEntry{g: g, tx: tx}
			}
		}
		if len(sm) != len(lm) {
			t.Errorf("%s/%s: %d vs %d tcIds", f.Name, twinName, len(sm), len(lm))
		}
		for tc, se := range sm {
			le, ok := lm[tc]
			if !ok {
				t.Errorf("%s: tcId %d missing from twin %s", f.Name, tc, twinName)
				continue
			}
			dupCases++
			s, l := se.tx, le.tx
			if s.TcID != l.TcID || s.Comment != l.Comment || s.Key != l.Key ||
				s.Tweak != l.Tweak || s.Result != l.Result {
				t.Errorf("%s tcId %d: metadata differs from twin %s", f.Name, tc, twinName)
			}
			if len(s.Flags) != len(l.Flags) || (len(s.Flags) == 1 && s.Flags[0] != l.Flags[0]) {
				t.Errorf("%s tcId %d: flags %v vs %v", f.Name, tc, s.Flags, l.Flags)
			}
			if se.g.KeySize != le.g.KeySize || se.g.Radix != le.g.Radix || se.g.MsgSize != le.g.MsgSize {
				t.Errorf("%s tcId %d: group metadata differs from twin", f.Name, tc)
			}
			if utf8.RuneCountInString(s.Msg) != len(l.Msg) {
				t.Errorf("%s tcId %d: msg rune count %d != list length %d", f.Name, tc, utf8.RuneCountInString(s.Msg), len(l.Msg))
			}
			if utf8.RuneCountInString(s.CT) != len(l.CT) {
				t.Errorf("%s tcId %d: ct rune count %d != list length %d", f.Name, tc, utf8.RuneCountInString(s.CT), len(l.CT))
			}
			if len(s.Flags) == 1 && s.Flags[0] == "InvalidPlaintext" {
				// The string and list encodings of invalid plaintexts are
				// intentionally not digit-for-digit twins (e.g. -1 is
				// written as a non-alphabet rune in the string form).
				continue
			}
			alphaIndex := make(map[rune]int64, utf8.RuneCountInString(se.g.Alphabet))
			for i, r := range []rune(se.g.Alphabet) {
				alphaIndex[r] = int64(i)
			}
			encode := func(str string) ([]int64, bool) {
				out := make([]int64, 0, utf8.RuneCountInString(str))
				for _, r := range str {
					d, ok := alphaIndex[r]
					if !ok {
						return nil, false
					}
					out = append(out, d)
				}
				return out, true
			}
			if ms, ok := encode(s.Msg); !ok {
				t.Errorf("%s tcId %d: msg %s has rune outside alphabet", f.Name, tc, v2ShortStr(s.Msg))
			} else if !v2EqualI64(ms, l.Msg) {
				t.Errorf("%s tcId %d: msg digits %s != twin %s", f.Name, tc, v2ShortI64s(ms), v2ShortI64s(l.Msg))
			}
			if cs, ok := encode(s.CT); !ok {
				t.Errorf("%s tcId %d: ct %s has rune outside alphabet", f.Name, tc, v2ShortStr(s.CT))
			} else if !v2EqualI64(cs, l.CT) {
				t.Errorf("%s tcId %d: ct digits %s != twin %s", f.Name, tc, v2ShortI64s(cs), v2ShortI64s(l.CT))
			}
		}
	}
	v2WantInt(t, "base/radix file pairs", pairs, v2WantStrFiles)
	v2WantInt(t, "duplicated cases across pairs", dupCases, v2WantDuplicateCases)
	v2WantInt(t, "unique cases", v2WantTests-dupCases, v2WantUniqueCases)
}

// --- Behavior test ----------------------------------------------------------

type v2Accounting struct {
	totalSeen int
	strTests  int
	listTests int

	executed int
	unrep    int

	unrepNeg        int
	unrepTooLarge   int
	unrepEmptyCT    int
	unrepNonEmptyCT int

	validNormal        int
	validNormalEmptyCT int
	validSmallEnc      int
	validSmallDec      int
	validSmallEmptyCT  int
	validCTEmpty       int
	invalidCTEmpty     int
	invalidCTNonEmpty  int

	invPlainCTEmpty    int
	invPlainCTNonEmpty int

	invKey     int
	invKeyBits map[int]int

	invMsg     int
	invMsgLen0 int
	invMsgLen1 int

	invPlainStr            int
	invPlainStrInvalidUTF8 int
	invPlainStrEmptyCT     int
	invPlainStrDecrypt     int

	invPlainListRep        int
	invPlainListRepEmptyCT int
	invPlainListRepDecrypt int
}

func TestWycheproofV2(t *testing.T) {
	files := v2LoadAll(t)
	acc := &v2Accounting{invKeyBits: make(map[int]int)}
	for _, f := range files {
		t.Run(f.Name, func(t *testing.T) {
			if f.IsStr {
				v2RunStrFile(t, f, acc)
			} else {
				v2RunListFile(t, f, acc)
			}
		})
	}

	// Accounting: every one of the 57,246 tests was either executed or
	// classified as unrepresentable at the []uint16 boundary.
	v2WantInt(t, "total tests seen", acc.totalSeen, v2WantTests)
	v2WantInt(t, "str tests seen", acc.strTests, v2WantStrTests)
	v2WantInt(t, "list tests seen", acc.listTests, v2WantListTests)
	v2WantInt(t, "str+list tests seen", acc.strTests+acc.listTests, v2WantTests)
	v2WantInt(t, "executed cipher cases", acc.executed, v2WantExecuted)
	v2WantInt(t, "unrepresentable cases", acc.unrep, v2WantUnrep)
	v2WantInt(t, "executed+unrepresentable", acc.executed+acc.unrep, v2WantTests)
	v2WantInt(t, "executed+unrepresentable vs seen", acc.executed+acc.unrep, acc.totalSeen)

	v2WantInt(t, "unrepresentable negative (-1)", acc.unrepNeg, v2WantUnrepNeg)
	v2WantInt(t, "unrepresentable >65535 (65536)", acc.unrepTooLarge, v2WantUnrepTooLarge)
	v2WantInt(t, "unrepresentable negative+too-large", acc.unrepNeg+acc.unrepTooLarge, v2WantUnrep)
	v2WantInt(t, "unrepresentable empty ct", acc.unrepEmptyCT, v2WantUnrepCTEmpty)
	v2WantInt(t, "unrepresentable non-empty ct", acc.unrepNonEmptyCT, v2WantUnrepCTNonEmpty)
	v2WantInt(t, "unrepresentable ct partition", acc.unrepEmptyCT+acc.unrepNonEmptyCT, v2WantUnrep)

	v2WantInt(t, "valid normal encrypt+decrypt cases", acc.validNormal, v2WantNormalValid)
	v2WantInt(t, "valid normal empty ct", acc.validNormalEmptyCT, 0)
	v2WantInt(t, "valid SmallMessageSize encrypt ErrDomainTooSmall", acc.validSmallEnc, v2WantSmallValid)
	v2WantInt(t, "valid SmallMessageSize decrypt ErrDomainTooSmall", acc.validSmallDec, v2WantSmallValid)
	v2WantInt(t, "valid SmallMessageSize empty ct", acc.validSmallEmptyCT, 0)
	v2WantInt(t, "valid empty ct total", acc.validCTEmpty, v2WantValidCTEmpty)
	v2WantInt(t, "valid composition", acc.validNormal+acc.validSmallEnc, v2WantValid)

	v2WantInt(t, "invalid empty ct total", acc.invalidCTEmpty, v2WantInvalidCTEmpty)
	v2WantInt(t, "invalid non-empty ct total", acc.invalidCTNonEmpty, v2WantInvalidCTNonEmpty)
	v2WantInt(t, "invalid ct partition", acc.invalidCTEmpty+acc.invalidCTNonEmpty, v2WantInvalid)
	v2WantInt(t, "invalid empty ct consistency", acc.invalidCTEmpty, acc.invKey+acc.invMsg+acc.invPlainCTEmpty)
	v2WantInt(t, "invalid non-empty ct consistency", acc.invalidCTNonEmpty, acc.invPlainCTNonEmpty)

	v2WantInt(t, "InvalidPlaintext empty ct", acc.invPlainCTEmpty, v2WantInvPlainCTEmpty)
	v2WantInt(t, "InvalidPlaintext non-empty ct", acc.invPlainCTNonEmpty, v2WantInvPlainCTNonEmpty)
	v2WantInt(t, "InvalidPlaintext ct partition", acc.invPlainCTEmpty+acc.invPlainCTNonEmpty, v2WantInvalidPlainStr+v2WantInvalidPlainList+v2WantUnrep)

	v2WantInt(t, "InvalidKeySize constructor rejections", acc.invKey, v2WantInvalidKeySize)
	v2WantInt(t, "InvalidKeySize distinct bit sizes", len(acc.invKeyBits), 5)
	for _, bits := range []int{0, 8, 64, 160, 320} {
		v2WantInt(t, fmt.Sprintf("InvalidKeySize %d-bit keys", bits), acc.invKeyBits[bits], 22)
	}

	v2WantInt(t, "InvalidMessageSize rejections", acc.invMsg, v2WantInvalidMsgSize)
	v2WantInt(t, "InvalidMessageSize length 0", acc.invMsgLen0, 66)
	v2WantInt(t, "InvalidMessageSize length 1", acc.invMsgLen1, 66)
	v2WantInt(t, "InvalidMessageSize length partition", acc.invMsgLen0+acc.invMsgLen1, v2WantInvalidMsgSize)

	v2WantInt(t, "InvalidPlaintext str rejections", acc.invPlainStr, v2WantInvalidPlainStr)
	v2WantInt(t, "InvalidPlaintext str invalid UTF-8", acc.invPlainStrInvalidUTF8, 0)
	v2WantInt(t, "InvalidPlaintext str empty ct", acc.invPlainStrEmptyCT, v2WantStrPlainEmptyCT)
	v2WantInt(t, "InvalidPlaintext str decrypt checks", acc.invPlainStrDecrypt, v2WantStrPlainDecrypt)
	v2WantInt(t, "InvalidPlaintext str partition", acc.invPlainStrEmptyCT+acc.invPlainStrDecrypt, v2WantInvalidPlainStr)

	v2WantInt(t, "InvalidPlaintext list representable rejections", acc.invPlainListRep, v2WantInvalidPlainList)
	v2WantInt(t, "InvalidPlaintext list representable empty ct", acc.invPlainListRepEmptyCT, v2WantListPlainEmptyCT)
	v2WantInt(t, "InvalidPlaintext list representable decrypt checks", acc.invPlainListRepDecrypt, v2WantListPlainDecrypt)
	v2WantInt(t, "InvalidPlaintext list representable partition", acc.invPlainListRepEmptyCT+acc.invPlainListRepDecrypt, v2WantInvalidPlainList)
	v2WantInt(t, "InvalidPlaintext decrypt checks total", acc.invPlainStrDecrypt+acc.invPlainListRepDecrypt, v2WantPlainDecryptTotal)
	v2WantInt(t, "InvalidPlaintext empty ct consistency", acc.invPlainCTEmpty, acc.invPlainStrEmptyCT+acc.invPlainListRepEmptyCT+acc.unrepEmptyCT)
	v2WantInt(t, "InvalidPlaintext non-empty ct consistency", acc.invPlainCTNonEmpty, acc.invPlainStrDecrypt+acc.invPlainListRepDecrypt+acc.unrepNonEmptyCT)

	v2WantInt(t, "executed composition", acc.validNormal+acc.validSmallEnc+acc.invKey+acc.invMsg+acc.invPlainStr+acc.invPlainListRep, v2WantExecuted)
	v2WantInt(t, "invalid composition", acc.invKey+acc.invMsg+acc.invPlainStr+acc.invPlainListRep+acc.unrep, v2WantInvalid)

	t.Logf("Wycheproof v2 accounting: tested=%d; executed=%d (valid-normal=%d, valid-small=%d enc/%d dec, invalid-key=%d, invalid-msg-size=%d [len0=%d len1=%d], invalid-plaintext-str=%d, invalid-plaintext-list-rep=%d); unrepresentable=%d (negative=%d, >65535=%d, ct-empty=%d, ct-nonempty=%d); executed+unrepresentable=%d",
		acc.totalSeen, acc.executed, acc.validNormal, acc.validSmallEnc, acc.validSmallDec,
		acc.invKey, acc.invMsg, acc.invMsgLen0, acc.invMsgLen1, acc.invPlainStr, acc.invPlainListRep,
		acc.unrep, acc.unrepNeg, acc.unrepTooLarge, acc.unrepEmptyCT, acc.unrepNonEmptyCT,
		acc.executed+acc.unrep)
	t.Logf("Wycheproof v2 ct details: validCTEmpty=%d; invalidCTEmpty=%d invalidCTNonEmpty=%d; invalidPlainCTEmpty=%d invalidPlainCTNonEmpty=%d; strPlainInvalidUTF8=%d strPlainEmptyCT=%d strPlainDecrypt=%d; listPlainDecrypt=%d listPlainEmptyCT=%d",
		acc.validCTEmpty, acc.invalidCTEmpty, acc.invalidCTNonEmpty,
		acc.invPlainCTEmpty, acc.invPlainCTNonEmpty,
		acc.invPlainStrInvalidUTF8, acc.invPlainStrEmptyCT, acc.invPlainStrDecrypt,
		acc.invPlainListRepDecrypt, acc.invPlainListRepEmptyCT)
}

func v2RunStrFile(t *testing.T, f *v2File, acc *v2Accounting) {
	t.Helper()
	failures := 0
	fail := func(format string, args ...any) {
		failures++
		if failures <= 20 {
			t.Errorf(format, args...)
		}
	}
	for gi := range f.StrGroups {
		g := &f.StrGroups[gi]
		runes := []rune(g.Alphabet)
		members := make(map[rune]struct{}, len(runes))
		for _, r := range runes {
			members[r] = struct{}{}
		}
		cache := make(map[string]*fpe.StringCipher)
		getCipher := func(key []byte) (*fpe.StringCipher, error) {
			if c, ok := cache[string(key)]; ok {
				return c, nil
			}
			c, err := fpe.NewStringCipher(key, g.Alphabet)
			if err != nil {
				return nil, err
			}
			cache[string(key)] = c
			return c, nil
		}
		for ti := range g.Tests {
			tx := &g.Tests[ti]
			flag := tx.Flags[0]
			acc.strTests++
			acc.totalSeen++
			acc.executed++

			key, err := hex.DecodeString(tx.Key)
			if err != nil {
				fail("%s tcId %d: decode key hex: %v", f.Name, tx.TcID, err)
				continue
			}
			tweak, err := hex.DecodeString(tx.Tweak)
			if err != nil {
				fail("%s tcId %d: decode tweak hex: %v", f.Name, tx.TcID, err)
				continue
			}
			ctx := fmt.Sprintf("%s tcId=%d (radix=%d flag=%s result=%s)", f.Name, tx.TcID, g.Radix, flag, tx.Result)

			ctEmpty := tx.CT == ""
			if tx.Result == "invalid" {
				if ctEmpty {
					acc.invalidCTEmpty++
				} else {
					acc.invalidCTNonEmpty++
				}
			} else if ctEmpty {
				acc.validCTEmpty++
			}
			if flag == "InvalidPlaintext" {
				if ctEmpty {
					acc.invPlainCTEmpty++
				} else {
					acc.invPlainCTNonEmpty++
				}
			}

			switch flag {
			case "InvalidKeySize":
				acc.invKey++
				acc.invKeyBits[len(key)*8]++
				if len(key) == 16 || len(key) == 24 || len(key) == 32 {
					fail("%s: data anomaly: key length %d is valid for InvalidKeySize", ctx, len(key))
					continue
				}
				if _, err := fpe.NewStringCipher(key, g.Alphabet); !errors.Is(err, fpe.ErrInvalidKeySize) {
					fail("%s: NewStringCipher(key, alphabet) err=%v, want ErrInvalidKeySize", ctx, err)
				}

			case "SmallMessageSize":
				acc.validSmallEnc++
				if tx.Result != "valid" {
					fail("%s: data anomaly: result %q, want valid", ctx, tx.Result)
				}
				if !v2AllRunesIn(tx.Msg, members) {
					fail("%s: data anomaly: msg %s contains rune outside alphabet", ctx, v2ShortStr(tx.Msg))
				}
				if !v2AllRunesIn(tx.CT, members) {
					fail("%s: data anomaly: ct %s contains rune outside alphabet", ctx, v2ShortStr(tx.CT))
				}
				c, err := getCipher(key)
				if err != nil {
					fail("%s: NewStringCipher unexpected error: %v", ctx, err)
					continue
				}
				if _, err := c.Encrypt(tx.Msg, tweak); !errors.Is(err, fpe.ErrDomainTooSmall) {
					fail("%s: Encrypt(msg %s) err=%v, want ErrDomainTooSmall", ctx, v2ShortStr(tx.Msg), err)
				}
				if ctEmpty {
					acc.validSmallEmptyCT++
					fail("%s: valid SmallMessageSize case has empty ct", ctx)
					continue
				}
				if v2DomainAtLeast(g.Radix, utf8.RuneCountInString(tx.CT)) {
					fail("%s: data anomaly: SmallMessageSize ct domain is not below 1,000,000", ctx)
				}
				acc.validSmallDec++
				if _, err := c.Decrypt(tx.CT, tweak); !errors.Is(err, fpe.ErrDomainTooSmall) {
					fail("%s: Decrypt(ct %s) err=%v, want ErrDomainTooSmall", ctx, v2ShortStr(tx.CT), err)
				}

			case "EdgeCasePrf", "EdgeCaseState", "LargeMessageSize", "NormalMessageSize":
				acc.validNormal++
				if tx.Result != "valid" {
					fail("%s: data anomaly: result %q, want valid", ctx, tx.Result)
				}
				if ctEmpty {
					acc.validNormalEmptyCT++
					fail("%s: valid case has empty ct", ctx)
					continue
				}
				n := utf8.RuneCountInString(tx.Msg)
				if n < 2 {
					fail("%s: data anomaly: valid message length %d < 2", ctx, n)
				}
				if !v2DomainAtLeast(g.Radix, n) {
					fail("%s: data anomaly: non-SmallMessageSize valid case has radix^n < 1,000,000", ctx)
				}
				c, err := getCipher(key)
				if err != nil {
					fail("%s: NewStringCipher unexpected error: %v", ctx, err)
					continue
				}
				got, err := c.Encrypt(tx.Msg, tweak)
				if err != nil {
					fail("%s: Encrypt(msg %s) err=%v, want nil", ctx, v2ShortStr(tx.Msg), err)
				} else if got != tx.CT {
					fail("%s: Encrypt(msg %s) = %s, want ct %s", ctx, v2ShortStr(tx.Msg), v2ShortStr(got), v2ShortStr(tx.CT))
				}
				dec, err := c.Decrypt(tx.CT, tweak)
				if err != nil {
					fail("%s: Decrypt(ct %s) err=%v, want nil", ctx, v2ShortStr(tx.CT), err)
				} else if dec != tx.Msg {
					fail("%s: Decrypt(ct %s) = %s, want msg %s", ctx, v2ShortStr(tx.CT), v2ShortStr(dec), v2ShortStr(tx.Msg))
				}

			case "InvalidMessageSize":
				acc.invMsg++
				n := utf8.RuneCountInString(tx.Msg)
				switch n {
				case 0:
					acc.invMsgLen0++
				case 1:
					acc.invMsgLen1++
				default:
					fail("%s: data anomaly: InvalidMessageSize msg length %d, want 0 or 1", ctx, n)
				}
				c, err := getCipher(key)
				if err != nil {
					fail("%s: NewStringCipher unexpected error: %v", ctx, err)
					continue
				}
				if _, err := c.Encrypt(tx.Msg, tweak); !errors.Is(err, fpe.ErrInputTooShort) {
					fail("%s: Encrypt(msg %s) err=%v, want ErrInputTooShort", ctx, v2ShortStr(tx.Msg), err)
				}

			case "InvalidPlaintext":
				acc.invPlainStr++
				n := utf8.RuneCountInString(tx.Msg)
				if n < 2 {
					fail("%s: data anomaly: InvalidPlaintext msg length %d < 2", ctx, n)
				}
				wantErr := fpe.ErrSymbolNotInAlphabet
				if !utf8.ValidString(tx.Msg) {
					// No vendored case has invalid UTF-8; this branch pins
					// the expected sentinel if future data ever does.
					acc.invPlainStrInvalidUTF8++
					wantErr = fpe.ErrInvalidUTF8
				} else {
					bad := 0
					for _, r := range tx.Msg {
						if _, ok := members[r]; !ok {
							bad++
						}
					}
					if bad == 0 {
						fail("%s: data anomaly: msg %s has no rune outside alphabet", ctx, v2ShortStr(tx.Msg))
					} else if bad != 1 {
						fail("%s: data anomaly: msg %s has %d runes outside alphabet, want 1", ctx, v2ShortStr(tx.Msg), bad)
					}
				}
				c, err := getCipher(key)
				if err != nil {
					fail("%s: NewStringCipher unexpected error: %v", ctx, err)
					continue
				}
				if _, err := c.Encrypt(tx.Msg, tweak); !errors.Is(err, wantErr) {
					fail("%s: Encrypt(msg %s) err=%v, want %v", ctx, v2ShortStr(tx.Msg), err, wantErr)
				}
				if ctEmpty {
					acc.invPlainStrEmptyCT++
					continue
				}
				if !utf8.ValidString(tx.CT) || !v2AllRunesIn(tx.CT, members) {
					fail("%s: data anomaly: InvalidPlaintext ct %s is not over the alphabet", ctx, v2ShortStr(tx.CT))
					continue
				}
				nCT := utf8.RuneCountInString(tx.CT)
				if nCT != n {
					fail("%s: data anomaly: ct rune count %d != msg rune count %d", ctx, nCT, n)
				}
				if !v2DomainAtLeast(g.Radix, nCT) {
					fail("%s: data anomaly: InvalidPlaintext ct domain < 1,000,000", ctx)
					continue
				}
				acc.invPlainStrDecrypt++
				dec, err := c.Decrypt(tx.CT, tweak)
				if err != nil {
					fail("%s: Decrypt(ct %s) err=%v, want nil", ctx, v2ShortStr(tx.CT), err)
				} else if dec == tx.Msg {
					fail("%s: Decrypt(ct %s) returned the invalid plaintext %s", ctx, v2ShortStr(tx.CT), v2ShortStr(dec))
				}

			default:
				fail("%s: unhandled flag %q", ctx, flag)
			}
		}
	}
	if failures > 20 {
		t.Errorf("%s: %d total failures (first 20 shown above)", f.Name, failures)
	}
}

func v2RunListFile(t *testing.T, f *v2File, acc *v2Accounting) {
	t.Helper()
	failures := 0
	fail := func(format string, args ...any) {
		failures++
		if failures <= 20 {
			t.Errorf(format, args...)
		}
	}
	for gi := range f.ListGroups {
		g := &f.ListGroups[gi]
		cache := make(map[string]*fpe.Cipher)
		getCipher := func(key []byte) (*fpe.Cipher, error) {
			if c, ok := cache[string(key)]; ok {
				return c, nil
			}
			c, err := fpe.NewCipher(g.Radix, key)
			if err != nil {
				return nil, err
			}
			cache[string(key)] = c
			return c, nil
		}
		for ti := range g.Tests {
			tx := &g.Tests[ti]
			flag := tx.Flags[0]
			acc.listTests++
			acc.totalSeen++
			isUnrepPlain := flag == "InvalidPlaintext" && v2HasUnrepDigit(tx.Msg)
			if isUnrepPlain {
				acc.unrep++
			} else {
				acc.executed++
			}

			key, err := hex.DecodeString(tx.Key)
			if err != nil {
				fail("%s tcId %d: decode key hex: %v", f.Name, tx.TcID, err)
				continue
			}
			tweak, err := hex.DecodeString(tx.Tweak)
			if err != nil {
				fail("%s tcId %d: decode tweak hex: %v", f.Name, tx.TcID, err)
				continue
			}
			ctx := fmt.Sprintf("%s tcId=%d (radix=%d flag=%s result=%s)", f.Name, tx.TcID, g.Radix, flag, tx.Result)

			ctEmpty := len(tx.CT) == 0
			if tx.Result == "invalid" {
				if ctEmpty {
					acc.invalidCTEmpty++
				} else {
					acc.invalidCTNonEmpty++
				}
			} else if ctEmpty {
				acc.validCTEmpty++
			}
			if flag == "InvalidPlaintext" {
				if ctEmpty {
					acc.invPlainCTEmpty++
				} else {
					acc.invPlainCTNonEmpty++
				}
			}

			switch flag {
			case "InvalidKeySize":
				acc.invKey++
				acc.invKeyBits[len(key)*8]++
				if len(key) == 16 || len(key) == 24 || len(key) == 32 {
					fail("%s: data anomaly: key length %d is valid for InvalidKeySize", ctx, len(key))
					continue
				}
				if _, err := fpe.NewCipher(g.Radix, key); !errors.Is(err, fpe.ErrInvalidKeySize) {
					fail("%s: NewCipher(radix, key) err=%v, want ErrInvalidKeySize", ctx, err)
				}

			case "InvalidPlaintext":
				// Collect every digit outside [0, radix). The vendored files
				// have exactly one offending digit per InvalidPlaintext case.
				var badVals []int64
				for _, d := range tx.Msg {
					if d < 0 || d >= int64(g.Radix) {
						badVals = append(badVals, d)
					}
				}
				if len(badVals) != 1 {
					fail("%s: data anomaly: %d out-of-range digits %s, want 1", ctx, len(badVals), v2ShortI64s(badVals))
				}
				if isUnrepPlain {
					// The plaintext contains a digit outside uint16: it cannot
					// be passed through the []uint16 API. Validate data shape
					// and count it, without constructing or calling a Cipher.
					if tx.Result != "invalid" {
						fail("%s: data anomaly: unrepresentable InvalidPlaintext result=%q, want invalid", ctx, tx.Result)
					}
					negs, bigs := 0, 0
					for _, d := range tx.Msg {
						if d < 0 {
							negs++
							if d != -1 {
								fail("%s: data anomaly: negative digit %d, want -1 only", ctx, d)
							}
						}
						if d > 65535 {
							bigs++
							if d != 65536 {
								fail("%s: data anomaly: digit %d > 65535, want 65536 only", ctx, d)
							}
						}
					}
					if negs+bigs != 1 {
						fail("%s: data anomaly: %d unrepresentable digits, want 1", ctx, negs+bigs)
					}
					if negs > 0 {
						acc.unrepNeg++
					} else {
						acc.unrepTooLarge++
					}
					if ctEmpty {
						acc.unrepEmptyCT++
					} else {
						acc.unrepNonEmptyCT++
					}
					continue
				}

				acc.invPlainListRep++
				if tx.Result != "invalid" {
					fail("%s: data anomaly: representable InvalidPlaintext result=%q, want invalid", ctx, tx.Result)
				}
				if len(badVals) != 1 || badVals[0] != int64(g.Radix) {
					fail("%s: data anomaly: offending digits %s, want single digit == radix %d", ctx, v2ShortI64s(badVals), g.Radix)
					continue
				}
				msg, ok := v2ToUint16(tx.Msg)
				if !ok {
					fail("%s: data anomaly: representable plaintext failed uint16 conversion", ctx)
					continue
				}
				ct, ok := v2ToUint16(tx.CT)
				if !ok {
					fail("%s: data anomaly: ct %s failed uint16 conversion", ctx, v2ShortI64s(tx.CT))
					continue
				}
				c, err := getCipher(key)
				if err != nil {
					fail("%s: NewCipher unexpected error: %v", ctx, err)
					continue
				}
				if _, err := c.Encrypt(msg, tweak); !errors.Is(err, fpe.ErrSymbolOutOfRange) {
					fail("%s: Encrypt(msg %s) err=%v, want ErrSymbolOutOfRange", ctx, v2ShortU16s(msg), err)
				}
				if ctEmpty {
					acc.invPlainListRepEmptyCT++
					continue
				}
				if !v2DomainAtLeast(g.Radix, len(tx.CT)) {
					fail("%s: data anomaly: InvalidPlaintext ct domain < 1,000,000", ctx)
					continue
				}
				acc.invPlainListRepDecrypt++
				dec, err := c.Decrypt(ct, tweak)
				if err != nil {
					fail("%s: Decrypt(ct %s) err=%v, want nil", ctx, v2ShortU16s(ct), err)
				} else if v2EqualU16(dec, msg) {
					fail("%s: Decrypt(ct %s) returned the invalid plaintext %s", ctx, v2ShortU16s(ct), v2ShortU16s(dec))
				}

			case "SmallMessageSize":
				acc.validSmallEnc++
				if tx.Result != "valid" {
					fail("%s: data anomaly: result %q, want valid", ctx, tx.Result)
				}
				msg, ok := v2ToUint16(tx.Msg)
				if !ok {
					fail("%s: data anomaly: SmallMessageSize msg %s not representable", ctx, v2ShortI64s(tx.Msg))
					continue
				}
				c, err := getCipher(key)
				if err != nil {
					fail("%s: NewCipher unexpected error: %v", ctx, err)
					continue
				}
				if _, err := c.Encrypt(msg, tweak); !errors.Is(err, fpe.ErrDomainTooSmall) {
					fail("%s: Encrypt(msg %s) err=%v, want ErrDomainTooSmall", ctx, v2ShortU16s(msg), err)
				}
				if ctEmpty {
					acc.validSmallEmptyCT++
					fail("%s: valid SmallMessageSize case has empty ct", ctx)
					continue
				}
				ct, ok := v2ToUint16(tx.CT)
				if !ok {
					fail("%s: data anomaly: SmallMessageSize ct %s not representable", ctx, v2ShortI64s(tx.CT))
					continue
				}
				if v2DomainAtLeast(g.Radix, len(tx.CT)) {
					fail("%s: data anomaly: SmallMessageSize ct domain is not below 1,000,000", ctx)
				}
				acc.validSmallDec++
				if _, err := c.Decrypt(ct, tweak); !errors.Is(err, fpe.ErrDomainTooSmall) {
					fail("%s: Decrypt(ct %s) err=%v, want ErrDomainTooSmall", ctx, v2ShortU16s(ct), err)
				}

			case "EdgeCasePrf", "EdgeCaseState", "LargeMessageSize", "NormalMessageSize":
				acc.validNormal++
				if tx.Result != "valid" {
					fail("%s: data anomaly: result %q, want valid", ctx, tx.Result)
				}
				if ctEmpty {
					acc.validNormalEmptyCT++
					fail("%s: valid case has empty ct", ctx)
					continue
				}
				if len(tx.Msg) < 2 {
					fail("%s: data anomaly: valid message length %d < 2", ctx, len(tx.Msg))
				}
				if !v2DomainAtLeast(g.Radix, len(tx.Msg)) {
					fail("%s: data anomaly: non-SmallMessageSize valid case has radix^n < 1,000,000", ctx)
				}
				msg, ok := v2ToUint16(tx.Msg)
				if !ok {
					fail("%s: data anomaly: valid msg %s not representable", ctx, v2ShortI64s(tx.Msg))
					continue
				}
				ct, ok := v2ToUint16(tx.CT)
				if !ok {
					fail("%s: data anomaly: valid ct %s not representable", ctx, v2ShortI64s(tx.CT))
					continue
				}
				c, err := getCipher(key)
				if err != nil {
					fail("%s: NewCipher unexpected error: %v", ctx, err)
					continue
				}
				got, err := c.Encrypt(msg, tweak)
				if err != nil {
					fail("%s: Encrypt(msg %s) err=%v, want nil", ctx, v2ShortU16s(msg), err)
				} else if !v2EqualU16(got, ct) {
					fail("%s: Encrypt(msg %s) = %s, want ct %s", ctx, v2ShortU16s(msg), v2ShortU16s(got), v2ShortU16s(ct))
				}
				dec, err := c.Decrypt(ct, tweak)
				if err != nil {
					fail("%s: Decrypt(ct %s) err=%v, want nil", ctx, v2ShortU16s(ct), err)
				} else if !v2EqualU16(dec, msg) {
					fail("%s: Decrypt(ct %s) = %s, want msg %s", ctx, v2ShortU16s(ct), v2ShortU16s(dec), v2ShortU16s(msg))
				}

			case "InvalidMessageSize":
				acc.invMsg++
				switch len(tx.Msg) {
				case 0:
					acc.invMsgLen0++
				case 1:
					acc.invMsgLen1++
				default:
					fail("%s: data anomaly: InvalidMessageSize msg length %d, want 0 or 1", ctx, len(tx.Msg))
				}
				msg, ok := v2ToUint16(tx.Msg)
				if !ok {
					fail("%s: data anomaly: InvalidMessageSize msg %s not representable", ctx, v2ShortI64s(tx.Msg))
					continue
				}
				c, err := getCipher(key)
				if err != nil {
					fail("%s: NewCipher unexpected error: %v", ctx, err)
					continue
				}
				if _, err := c.Encrypt(msg, tweak); !errors.Is(err, fpe.ErrInputTooShort) {
					fail("%s: Encrypt(msg %s) err=%v, want ErrInputTooShort", ctx, v2ShortU16s(msg), err)
				}

			default:
				fail("%s: unhandled flag %q", ctx, flag)
			}
		}
	}
	if failures > 20 {
		t.Errorf("%s: %d total failures (first 20 shown above)", f.Name, failures)
	}
}
