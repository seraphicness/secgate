package suppressions

// A file is first searched for the literals of the catalogue (the "needles"), all at once and in one pass.
// Only where a needle occurs is a mechanism's own, more expensive rule applied. The search is an
// Aho-Corasick automaton over bytes: its cost is one table look-up for each byte, however many needles
// there are, and it can be fed a file piece by piece.
//
// Two things are folded into the search so that a needle is found wherever a rule could accept the text:
//
//   - ASCII letters are compared without case (the needles are lower case);
//   - zero bytes are passed over, so that text stored as UTF-16 or UTF-32 is searched like plain text.
//     Whether the text then really is a marker is decided afterwards (see scanFile).
//
// A rule that ignores case with Unicode's folding also accepts U+017F for "s" and U+212A for "k". The needles
// of such a mechanism are entered in every spelling (foldVariants).

// hitSet is a set of small numbers: which mechanisms had a needle in the text.
type hitSet []uint64

func (h hitSet) add(i int)      { h[i/64] |= 1 << (i % 64) }
func (h hitSet) has(i int) bool { return h[i/64]&(1<<(i%64)) != 0 }

func (h hitSet) any() bool {
	for _, w := range h {
		if w != 0 {
			return true
		}
	}
	return false
}

// matcher is the automaton. State 0 is the start.
type matcher struct {
	next  [][256]int32
	out   []hitSet // nil where no needle ends
	words int
}

// newMatcher builds the automaton for needles; owner[i] is the number of the mechanism needle i belongs to,
// and owners is how many mechanisms there are. An empty needle would match everywhere and is a programming
// error.
func newMatcher(needles [][]byte, owner []int, owners int) *matcher {
	m := &matcher{words: (owners + 63) / 64}
	m.next = append(m.next, [256]int32{})
	m.out = append(m.out, nil)
	// The trie: 0 marks "no edge" while it is built, which is safe because no edge leads back to the start.
	for i, needle := range needles {
		if len(needle) == 0 {
			panic("suppressions: empty needle")
		}
		state := int32(0)
		for _, b := range needle {
			if b >= 'A' && b <= 'Z' || b == 0 {
				panic("suppressions: a needle must be lower case and free of zero bytes")
			}
			if m.next[state][b] == 0 {
				m.next = append(m.next, [256]int32{})
				m.out = append(m.out, nil)
				m.next[state][b] = int32(len(m.next) - 1)
			}
			state = m.next[state][b]
		}
		if m.out[state] == nil {
			m.out[state] = make(hitSet, m.words)
		}
		m.out[state].add(owner[i])
	}
	// Failure links, breadth first; the edges that are missing are filled in from the state the failure
	// link leads to, so that scanning never has to follow a link.
	fail := make([]int32, len(m.next))
	var queue []int32
	for b := 0; b < 256; b++ {
		if s := m.next[0][b]; s != 0 {
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		state := queue[0]
		queue = queue[1:]
		if inherited := m.out[fail[state]]; inherited != nil {
			if m.out[state] == nil {
				m.out[state] = make(hitSet, m.words)
			}
			for i, w := range inherited {
				m.out[state][i] |= w
			}
		}
		for b := 0; b < 256; b++ {
			child := m.next[state][b]
			if child == 0 {
				m.next[state][b] = m.next[fail[state]][b]
				continue
			}
			fail[child] = m.next[fail[state]][b]
			queue = append(queue, child)
		}
	}
	return m
}

// newHits returns an empty set of the right size.
func (m *matcher) newHits() hitSet { return make(hitSet, m.words) }

// scan feeds data to the automaton, starting in state, and adds to hits the mechanisms a needle of which
// ends in data. It returns the state to go on from with the next piece of the same text.
func (m *matcher) scan(state int32, data []byte, hits hitSet) int32 {
	for _, b := range data {
		if b == 0 {
			continue
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		state = m.next[state][b]
		if out := m.out[state]; out != nil {
			for i, w := range out {
				hits[i] |= w
			}
		}
	}
	return state
}

// foldVariants returns the spellings of a lower-case needle under Unicode's simple case folding: besides its
// ASCII letters in either case, which the automaton handles, "s" may be written U+017F and "k" U+212A.
func foldVariants(needle string) []string {
	variants := []string{""}
	for i := 0; i < len(needle); i++ {
		c := needle[i]
		spellings := []string{string(c)}
		switch c {
		case 's':
			spellings = append(spellings, "ſ")
		case 'k':
			spellings = append(spellings, "K")
		}
		next := make([]string, 0, len(variants)*len(spellings))
		for _, v := range variants {
			for _, s := range spellings {
				next = append(next, v+s)
			}
		}
		variants = next
	}
	return variants
}
