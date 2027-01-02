package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/rank"
)

// tuiLayoutMode selects one of the 5 interactive TUI body layouts.
// The zero value (tuiLayoutClassic) preserves backwards-compatible defaults for
// callers that do not pass an explicit InitialLayout, while the CLI defaults to
// tuiLayoutMatrix when no layout preference is configured.
type tuiLayoutMode int

const (
	tuiLayoutClassic tuiLayoutMode = iota
	tuiLayoutMatrix
	tuiLayoutTable
	tuiLayoutSplit
	tuiLayoutCards
)

var tuiLayoutOrder = []tuiLayoutMode{
	tuiLayoutMatrix,
	tuiLayoutTable,
	tuiLayoutSplit,
	tuiLayoutCards,
	tuiLayoutClassic,
}

// defaultAppTUILayout is the out-of-the-box layout used by `subhop` and `subhop watch`.
const defaultAppTUILayout = "matrix"

// tuiLayoutNames returns the canonical names of all 5 interactive TUI layouts in cycle order.
func tuiLayoutNames() []string {
	out := make([]string, len(tuiLayoutOrder))
	for i, m := range tuiLayoutOrder {
		out[i] = m.String()
	}
	return out
}

func (m tuiLayoutMode) String() string {
	switch m {
	case tuiLayoutMatrix:
		return "matrix"
	case tuiLayoutTable:
		return "table"
	case tuiLayoutSplit:
		return "split"
	case tuiLayoutCards:
		return "cards"
	default:
		return "classic"
	}
}

func (m tuiLayoutMode) shortLabel() string {
	switch m {
	case tuiLayoutMatrix:
		return "mat"
	case tuiLayoutTable:
		return "tbl"
	case tuiLayoutSplit:
		return "spl"
	case tuiLayoutCards:
		return "crd"
	default:
		return "cls"
	}
}

func (m tuiLayoutMode) position() int {
	for i, cand := range tuiLayoutOrder {
		if cand == m {
			return i + 1
		}
	}
	return 1
}

func (m tuiLayoutMode) next() tuiLayoutMode {
	for i, cand := range tuiLayoutOrder {
		if cand == m {
			return tuiLayoutOrder[(i+1)%len(tuiLayoutOrder)]
		}
	}
	return tuiLayoutOrder[0]
}

func (m tuiLayoutMode) prev() tuiLayoutMode {
	for i, cand := range tuiLayoutOrder {
		if cand == m {
			return tuiLayoutOrder[(i-1+len(tuiLayoutOrder))%len(tuiLayoutOrder)]
		}
	}
	return tuiLayoutOrder[0]
}

func parseTUILayout(raw string) (tuiLayoutMode, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "matrix":
		return tuiLayoutMatrix, true
	case "table":
		return tuiLayoutTable, true
	case "split":
		return tuiLayoutSplit, true
	case "cards":
		return tuiLayoutCards, true
	case "classic":
		return tuiLayoutClassic, true
	default:
		return tuiLayoutClassic, false
	}
}

// truncateANSI truncates an ANSI-styled single-line string so its visible display width
// never exceeds maxWidth terminal cells. When truncated, it appends an ellipsis and resets SGR.
func truncateANSI(s string, maxWidth int, p palette) string {
	if maxWidth <= 0 {
		return ""
	}
	if visibleWidth(s) <= maxWidth {
		return s
	}
	if maxWidth == 1 {
		if p.reset != "" && strings.Contains(s, "\x1b[") {
			return "…" + p.reset
		}
		return "…"
	}
	limit := maxWidth - 1
	var out strings.Builder
	out.Grow(len(s) + 8)
	used := 0
	sawANSI := false
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			start := i
			i += 2
			for i < len(s) {
				b := s[i]
				i++
				if b >= '@' && b <= '~' {
					break
				}
			}
			out.WriteString(s[start:i])
			sawANSI = true
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		w := runeDisplayWidth(r)
		if used+w > limit {
			break
		}
		out.WriteString(s[i : i+size])
		i += size
		used += w
	}
	out.WriteRune('…')
	if sawANSI && p.reset != "" {
		out.WriteString(p.reset)
	}
	return out.String()
}

// fitANSICell clamps s to exact visible width (truncating with ellipsis or padding right with spaces).
func fitANSICell(s string, width int, p palette) string {
	if width <= 0 {
		return ""
	}
	clamped := truncateANSI(s, width, p)
	vw := visibleWidth(clamped)
	if vw < width {
		return clamped + strings.Repeat(" ", width-vw)
	}
	return clamped
}

func paletteForSlot(s provider.Slot, p palette) palette {
	if !s.Record.Disabled || p.dim == "" {
		return p
	}
	qPal := p
	qPal.green = p.dim
	qPal.amber = p.dim
	qPal.red = p.dim
	qPal.cyan = p.dim
	qPal.blue = p.dim
	qPal.magenta = p.dim
	qPal.bold = p.dim
	return qPal
}

func slotCleanName(s provider.Slot, maxW int) string {
	cleanAlias := sanitizeSingleLine(s.Record.Alias)
	cleanEmail := sanitizeSingleLine(s.Record.Email)
	cleanID := sanitizeSingleLine(s.Record.ID)
	name := sanitizeSingleLine(accountDisplayName(cleanAlias, cleanEmail, cleanID))
	if maxW > 0 && visibleWidth(name) > maxW {
		if cleanAlias != "" && visibleWidth(cleanAlias) <= maxW {
			return cleanAlias
		}
		return truncateDisplayWidth(name, maxW)
	}
	return name
}

func shortGroupLabel(label string) string {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "gemini":
		return "Gem"
	case "claude/gpt":
		return "3P"
	case "claude":
		return "Cld"
	case "fable":
		return "Fbl"
	case "codex":
		return "Cdx"
	case "grok":
		return "Grk"
	default:
		return truncateDisplayWidth(sanitizeSingleLine(label), 4)
	}
}

func shortProviderCode(prov string) string {
	switch strings.ToLower(strings.TrimSpace(prov)) {
	case "claude":
		return "cld"
	case "agy":
		return "agy"
	case "codex":
		return "cdx"
	case "grok":
		return "grk"
	default:
		return truncateDisplayWidth(sanitizeSingleLine(prov), 3)
	}
}

func renderShortProviderTag(prov string, disabled bool, p palette) string {
	code := shortProviderCode(prov)
	if disabled && p.dim != "" {
		return p.dim + code + p.reset
	}
	switch strings.ToLower(strings.TrimSpace(prov)) {
	case "claude":
		return p.magenta + p.bold + code + p.reset
	case "agy":
		return p.cyan + p.bold + code + p.reset
	case "codex":
		return p.green + p.bold + code + p.reset
	case "grok":
		return p.amber + p.bold + code + p.reset
	default:
		return p.bold + code + p.reset
	}
}

func colorForPct(remPct float64, p palette) string {
	if remPct < 20 {
		return p.red
	}
	if remPct < 50 {
		return p.amber
	}
	return p.green
}

type slotBindingInfo struct {
	hasQuota   bool
	remPct     float64
	bucket     *provider.Bucket
	shortTag   string
	fullTag    string
	resetsAt   *time.Time
	pace       rank.PaceInfo
	otherText  string
	stale      bool
	reasonText string
}

func windowShortCode(win string) string {
	switch strings.ToLower(strings.TrimSpace(win)) {
	case "weekly":
		return "7d"
	case "5h":
		return "5h"
	default:
		if win == "" || win == "other" {
			return ""
		}
		return truncateDisplayWidth(sanitizeSingleLine(win), 4)
	}
}

func computeSlotBindingInfo(s provider.Slot, now time.Time) slotBindingInfo {
	q := s.Quota
	if q == nil || len(q.Buckets) == 0 || isPayGoQuota(q) {
		return slotBindingInfo{
			hasQuota:   false,
			reasonText: FormatQuotaReason(q, now),
		}
	}
	groups := groupQuotaBuckets(s.Record.Provider, q.Buckets)
	type flatBucket struct {
		groupLabel string
		winCode    string
		bucket     *provider.Bucket
	}
	var all []flatBucket
	for _, g := range groups {
		if g.fiveH != nil {
			all = append(all, flatBucket{groupLabel: g.label, winCode: "5h", bucket: g.fiveH})
		}
		if g.weekly != nil {
			all = append(all, flatBucket{groupLabel: g.label, winCode: "7d", bucket: g.weekly})
		}
		for _, ob := range g.other {
			wc := windowShortCode(ob.Window)
			if wc == "" {
				wc = truncateDisplayWidth(sanitizeSingleLine(ob.ID), 4)
			}
			all = append(all, flatBucket{groupLabel: g.label, winCode: wc, bucket: ob})
		}
	}
	if len(all) == 0 {
		return slotBindingInfo{
			hasQuota:   false,
			reasonText: FormatQuotaReason(q, now),
		}
	}

	bestIdx := 0
	for i := 1; i < len(all); i++ {
		if all[i].bucket.RemainingPct < all[bestIdx].bucket.RemainingPct {
			bestIdx = i
		} else if all[i].bucket.RemainingPct == all[bestIdx].bucket.RemainingPct {
			// Tie-break toward weekly (7d) over 5h as the longer-term binding constraint.
			if all[i].winCode == "7d" && all[bestIdx].winCode != "7d" {
				bestIdx = i
			}
		}
	}
	bind := all[bestIdx]
	resetsAt := bind.bucket.ResetsAt
	if resetsAt == nil || resetsAt.IsZero() {
		for _, fb := range all {
			if fb.bucket.ResetsAt != nil && !fb.bucket.ResetsAt.IsZero() {
				if resetsAt == nil || fb.bucket.ResetsAt.Before(*resetsAt) {
					resetsAt = fb.bucket.ResetsAt
				}
			}
		}
	}

	shortTag := shortGroupLabel(bind.groupLabel)
	fullTag := sanitizeSingleLine(bind.groupLabel)
	if bind.winCode != "" {
		shortTag = shortTag + " " + bind.winCode
		fullTag = fullTag + " " + bind.winCode
	}

	// Build concise secondary bucket summary: prioritize other 7d windows first, then 5h windows.
	var otherWeekly []string
	var otherShort []string
	for i, fb := range all {
		if i == bestIdx {
			continue
		}
		part := fmt.Sprintf("%s %s %.0f%%", shortGroupLabel(fb.groupLabel), fb.winCode, fb.bucket.RemainingPct)
		if fb.winCode == "7d" {
			otherWeekly = append(otherWeekly, part)
		} else {
			otherShort = append(otherShort, part)
		}
	}
	otherParts := make([]string, 0, len(otherWeekly)+len(otherShort))
	otherParts = append(otherParts, otherWeekly...)
	otherParts = append(otherParts, otherShort...)
	otherText := strings.Join(otherParts, " · ")

	return slotBindingInfo{
		hasQuota:  true,
		remPct:    bind.bucket.RemainingPct,
		bucket:    bind.bucket,
		shortTag:  shortTag,
		fullTag:   fullTag,
		resetsAt:  resetsAt,
		pace:      rank.ComputePace(bind.bucket.RemainingPct, bind.bucket.Window, bind.bucket.ResetsAt, now),
		otherText: otherText,
		stale:     q.Stale,
	}
}

func formatPaceShortCell(pace rank.PaceInfo, p palette) string {
	switch pace.Status {
	case rank.PaceCritical:
		if pace.EstExhaustIn != nil && *pace.EstExhaustIn > 0 {
			return fmt.Sprintf("%scrit ~%s%s", p.red, formatCompactPaceDuration(*pace.EstExhaustIn), p.reset)
		}
		return fmt.Sprintf("%scrit%s", p.red, p.reset)
	case rank.PaceFast:
		if pace.EstExhaustIn != nil && *pace.EstExhaustIn > 0 {
			return fmt.Sprintf("%sfast ~%s%s", p.amber, formatCompactPaceDuration(*pace.EstExhaustIn), p.reset)
		}
		return fmt.Sprintf("%sfast%s", p.amber, p.reset)
	case rank.PaceSurplus:
		return fmt.Sprintf("%ssurplus%s", p.dim, p.reset)
	default:
		return fmt.Sprintf("%s-%s", p.dim, p.reset)
	}
}

// windowBlocksResult holds windowed body lines and updated row cursor after registering hitboxes.
type windowBlocksResult struct {
	lines           []string
	nextRow         int
	visibleAccounts int
}

// renderWindowedBlocks windows per-account vertical blocks around cursor, auto-collapsing
// unselected blocks on short viewports when collapseFn is provided, and registers hitboxes.
func renderWindowedBlocks(
	blocks [][]string,
	cursor int,
	curRow int,
	rawBudget int,
	hasTermHeight bool,
	effectiveWidth int,
	gapBetweenBlocks bool,
	collapseThreshold int,
	collapseFn func(i int, selected bool) []string,
	p palette,
	layout *tuiLayout,
) windowBlocksResult {
	startIdx, endIdx := 0, len(blocks)
	compactMode := !gapBetweenBlocks
	if hasTermHeight {
		cur := cursor
		if cur < 0 || cur >= len(blocks) {
			cur = 0
		}
		windowRows := func(blks [][]string, compact bool, a, b int) int {
			r := 0
			for k := a; k < b; k++ {
				r += physicalRows(blks[k], effectiveWidth)
			}
			if !compact && b-a > 1 {
				r += (b - a - 1)
			}
			if a > 0 {
				r += physicalRows([]string{fmt.Sprintf("  ↑ %d more above", a)}, effectiveWidth)
			}
			if b < len(blks) {
				r += physicalRows([]string{fmt.Sprintf("  ↓ %d more below", len(blks)-b)}, effectiveWidth)
			}
			return r
		}
		if windowRows(blocks, compactMode, 0, len(blocks)) > rawBudget {
			fitS, fitE := cur, cur+1
			for {
				grown := false
				if fitE < len(blocks) && windowRows(blocks, compactMode, fitS, fitE+1) <= rawBudget {
					fitE++
					grown = true
				}
				if fitS > 0 && windowRows(blocks, compactMode, fitS-1, fitE) <= rawBudget {
					fitS--
					grown = true
				}
				if !grown {
					break
				}
			}
			if collapseFn != nil && ((len(blocks) > 1 && fitE-fitS < collapseThreshold) || windowRows(blocks, true, cur, cur+1) > rawBudget) {
				compactMode = true
				for i := range blocks {
					if i != cur {
						blocks[i] = collapseFn(i, false)
					}
				}
				if windowRows(blocks, true, cur, cur+1) > rawBudget {
					blocks[cur] = collapseFn(cur, true)
				}
			}
			if windowRows(blocks, compactMode, 0, len(blocks)) <= rawBudget {
				startIdx, endIdx = 0, len(blocks)
			} else {
				startIdx, endIdx = cur, cur+1
				for {
					expanded := false
					if endIdx < len(blocks) && windowRows(blocks, compactMode, startIdx, endIdx+1) <= rawBudget {
						endIdx++
						expanded = true
					}
					if startIdx > 0 && windowRows(blocks, compactMode, startIdx-1, endIdx) <= rawBudget {
						startIdx--
						expanded = true
					}
					if !expanded {
						break
					}
				}
			}
		}
	}

	var bodyLines []string
	// Compute exact scroll-hint visibility so ultra-short viewports (e.g. 38x8) never overflow rawBudget.
	showUp := startIdx > 0
	showDown := endIdx < len(blocks)
	if hasTermHeight {
		used := 0
		for i := startIdx; i < endIdx; i++ {
			used += physicalRows(blocks[i], effectiveWidth)
		}
		if !compactMode && endIdx-startIdx > 1 {
			used += (endIdx - startIdx - 1)
		}
		upRowsEst := 0
		if showUp {
			upRowsEst = physicalRows([]string{fmt.Sprintf("  ↑ %d more above", startIdx)}, effectiveWidth)
		}
		downRowsEst := 0
		if showDown {
			downRowsEst = physicalRows([]string{fmt.Sprintf("  ↓ %d more below", len(blocks)-endIdx)}, effectiveWidth)
		}
		if used+upRowsEst+downRowsEst > rawBudget {
			if showDown && used+upRowsEst <= rawBudget {
				showDown = false
			} else {
				showUp = false
				showDown = false
			}
		}
	}
	if showUp {
		upLine := fmt.Sprintf("  %s↑ %d more above%s", p.dim, startIdx, p.reset)
		upRows := physicalRows([]string{upLine}, effectiveWidth)
		layout.addRowRange(curRow, upRows, effectiveWidth, tuiHitTarget{kind: hitScrollUp, index: startIdx - 1})
		bodyLines = append(bodyLines, upLine)
		curRow += upRows
	}
	for i := startIdx; i < endIdx; i++ {
		blkRows := physicalRows(blocks[i], effectiveWidth)
		layout.addRowRange(curRow, blkRows, effectiveWidth, tuiHitTarget{kind: hitAccount, index: i})
		bodyLines = append(bodyLines, blocks[i]...)
		curRow += blkRows
		if !compactMode && i < endIdx-1 {
			bodyLines = append(bodyLines, "")
			curRow++
		}
	}
	if showDown {
		downLine := fmt.Sprintf("  %s↓ %d more below%s", p.dim, len(blocks)-endIdx, p.reset)
		downRows := physicalRows([]string{downLine}, effectiveWidth)
		layout.addRowRange(curRow, downRows, effectiveWidth, tuiHitTarget{kind: hitScrollDown, index: endIdx})
		bodyLines = append(bodyLines, downLine)
		curRow += downRows
	}
	return windowBlocksResult{
		lines:           bodyLines,
		nextRow:         curRow,
		visibleAccounts: endIdx - startIdx,
	}
}

// ============================================================================
// Layout 1: MATRIX (Dual-Window Side-by-Side 5h | 7d per Model Family)
// ============================================================================

func formatMatrixQuotaLines(s provider.Slot, selected bool, p palette, now time.Time, effectiveWidth int) []string {
	qPal := paletteForSlot(s, p)
	rail := p.dim + "│" + p.reset
	if selected {
		rail = p.cyan + p.bold + "┃" + p.reset
	}
	prefix := "  " + rail + "  "
	if effectiveWidth < 56 {
		prefix = " " + rail + " "
	}

	q := s.Quota
	if q == nil || len(q.Buckets) == 0 || isPayGoQuota(q) {
		reason := FormatQuotaReason(q, now)
		col := qPal.amber
		if q == nil || q.Source == "loading" {
			col = qPal.dim
		}
		line := fmt.Sprintf("%s%s%s%s", prefix, col, reason, p.reset)
		return []string{truncateANSI(line, effectiveWidth, p)}
	}

	groups := groupQuotaBuckets(s.Record.Provider, q.Buckets)
	if len(groups) == 0 {
		line := fmt.Sprintf("%s%s%s%s", prefix, qPal.amber, FormatQuotaReason(q, now), p.reset)
		return []string{truncateANSI(line, effectiveWidth, p)}
	}

	staleSuffix := ""
	staleCompact := ""
	if q.Stale {
		staleSuffix = fmt.Sprintf(" %s(stale)%s", qPal.amber, p.reset)
		staleCompact = fmt.Sprintf(" %s(s)%s", qPal.amber, p.reset)
	}

	var lines []string
	addedStale := false
	for _, g := range groups {
		suffix := ""
		shortSuffix := ""
		if !addedStale && staleSuffix != "" {
			suffix = staleSuffix
			shortSuffix = staleCompact
			addedStale = true
		}

		if g.fiveH != nil && g.weekly != nil {
			lines = append(lines, formatMatrixDualRow(prefix, g.label, g.fiveH, g.weekly, qPal, p, now, effectiveWidth, suffix, shortSuffix))
			for _, ob := range g.other {
				wc := windowShortCode(ob.Window)
				if wc == "" {
					wc = truncateDisplayWidth(sanitizeSingleLine(ob.ID), 4)
				}
				lines = append(lines, formatMatrixSingleRow(prefix, "", wc, ob, qPal, p, now, effectiveWidth, "", ""))
			}
			continue
		}
		// Align weekly-only groups (e.g. Claude, Codex) into the 7d column at wide/medium
		// widths so 7d bars line up vertically with dual-window providers.
		if g.fiveH == nil && g.weekly != nil && effectiveWidth >= 70 {
			lines = append(lines, formatMatrixDualRow(prefix, g.label, nil, g.weekly, qPal, p, now, effectiveWidth, suffix, shortSuffix))
			suffix = ""
			shortSuffix = ""
			for _, ob := range g.other {
				wc := windowShortCode(ob.Window)
				if wc == "" {
					wc = truncateDisplayWidth(sanitizeSingleLine(ob.ID), 4)
				}
				lines = append(lines, formatMatrixSingleRow(prefix, "", wc, ob, qPal, p, now, effectiveWidth, "", ""))
			}
			continue
		}
		if g.fiveH != nil {
			lines = append(lines, formatMatrixSingleRow(prefix, g.label, "5h", g.fiveH, qPal, p, now, effectiveWidth, suffix, shortSuffix))
			suffix = ""
			shortSuffix = ""
		}
		if g.weekly != nil {
			lbl := g.label
			if g.fiveH != nil {
				lbl = ""
			}
			lines = append(lines, formatMatrixSingleRow(prefix, lbl, "7d", g.weekly, qPal, p, now, effectiveWidth, suffix, shortSuffix))
			suffix = ""
			shortSuffix = ""
		}
		for idx, ob := range g.other {
			lbl := ""
			if idx == 0 && g.fiveH == nil && g.weekly == nil {
				lbl = g.label
			}
			wc := windowShortCode(ob.Window)
			if wc == "" {
				wc = truncateDisplayWidth(sanitizeSingleLine(ob.ID), 4)
			}
			lines = append(lines, formatMatrixSingleRow(prefix, lbl, wc, ob, qPal, p, now, effectiveWidth, suffix, shortSuffix))
			suffix = ""
			shortSuffix = ""
		}
	}
	return lines
}

func formatMatrixDualRow(prefix, label string, fiveH, weekly *provider.Bucket, qPal, p palette, now time.Time, effectiveWidth int, suffix, shortSuffix string) string {
	cd7 := FormatCompactCountdown(weekly.ResetsAt, now)
	pace7 := renderCompactPaceCue(weekly, qPal, now)
	if pace7 == "" {
		paceRes := rank.ComputePace(weekly.RemainingPct, weekly.Window, weekly.ResetsAt, now)
		if paceRes.Status == rank.PaceSurplus && effectiveWidth >= 88 {
			pace7 = fmt.Sprintf(" %s· surplus%s", qPal.dim, p.reset)
		}
	} else if effectiveWidth >= 88 {
		pace7 = fmt.Sprintf(" %s·%s%s", qPal.dim, p.reset, pace7)
	}

	var line string
	switch {
	case effectiveWidth >= 90:
		lbl := fitANSICell(qPal.dim+sanitizeSingleLine(label)+p.reset, 11, p)
		const fiveHColW = 21 // "5h " (3) + bar6+pct (11) + " " (1) + cd (6)
		leftCell := strings.Repeat(" ", fiveHColW)
		if fiveH != nil {
			cd5 := FormatCompactCountdown(fiveH.ResetsAt, now)
			bar5 := RenderQuotaBarWidth(fiveH.RemainingPct, 6, qPal)
			t5 := fitANSICell(qPal.dim+cd5+p.reset, 6, p)
			leftCell = fitANSICell(fmt.Sprintf("%s5h%s %s %s", qPal.dim, p.reset, bar5, t5), fiveHColW, p)
		}
		bar7 := RenderQuotaBarWidth(weekly.RemainingPct, 8, qPal)
		t7 := fitANSICell(qPal.dim+cd7+p.reset, 6, p)
		base := fmt.Sprintf("%s%s %s %s│%s %s7d%s %s %s",
			prefix, lbl, leftCell,
			qPal.dim, p.reset,
			qPal.dim, p.reset, bar7, t7)
		if suffix != "" && visibleWidth(base)+visibleWidth(pace7)+visibleWidth(suffix) <= effectiveWidth {
			line = base + pace7 + suffix
		} else if suffix != "" && visibleWidth(base)+visibleWidth(suffix) <= effectiveWidth {
			line = base + suffix
		} else if shortSuffix != "" {
			line = truncateANSI(base, max(1, effectiveWidth-visibleWidth(shortSuffix)), p) + shortSuffix
		} else {
			line = base + pace7
		}
	case effectiveWidth >= 70:
		lbl := fitANSICell(qPal.dim+sanitizeSingleLine(label)+p.reset, 10, p)
		const fiveHColW = 18 // "5h " (3) + bar4+pct (9) + " " (1) + cd (5)
		leftCell := strings.Repeat(" ", fiveHColW)
		if fiveH != nil {
			cd5 := FormatCompactCountdown(fiveH.ResetsAt, now)
			bar5 := RenderQuotaBarWidth(fiveH.RemainingPct, 4, qPal)
			t5 := fitANSICell(qPal.dim+cd5+p.reset, 5, p)
			leftCell = fitANSICell(fmt.Sprintf("%s5h%s %s %s", qPal.dim, p.reset, bar5, t5), fiveHColW, p)
		}
		bar7 := RenderQuotaBarWidth(weekly.RemainingPct, 6, qPal)
		base := fmt.Sprintf("%s%s %s %s│%s %s7d%s %s %s%s%s",
			prefix, lbl, leftCell,
			qPal.dim, p.reset,
			qPal.dim, p.reset, bar7, qPal.dim, cd7, p.reset)
		if suffix != "" && visibleWidth(base)+visibleWidth(pace7)+visibleWidth(suffix) <= effectiveWidth {
			line = base + pace7 + suffix
		} else if suffix != "" && visibleWidth(base)+visibleWidth(suffix) <= effectiveWidth {
			line = base + suffix
		} else if shortSuffix != "" {
			line = truncateANSI(base, max(1, effectiveWidth-visibleWidth(shortSuffix)), p) + shortSuffix
		} else {
			line = base + pace7
		}
	case effectiveWidth >= 52:
		lbl := fitANSICell(qPal.dim+shortGroupLabel(label)+p.reset, 4, p)
		c5 := colorForPct(fiveH.RemainingPct, qPal)
		bar7 := RenderQuotaBarWidth(weekly.RemainingPct, 5, qPal)
		base := fmt.Sprintf("%s%s %s5h%s %s%3.0f%%%s %s│%s %s7d%s %s %s%s%s",
			prefix, lbl,
			qPal.dim, p.reset, c5, fiveH.RemainingPct, p.reset,
			qPal.dim, p.reset,
			qPal.dim, p.reset, bar7, qPal.dim, cd7, p.reset)
		if shortSuffix != "" {
			if visibleWidth(base)+visibleWidth(pace7)+visibleWidth(shortSuffix) <= effectiveWidth {
				line = base + pace7 + shortSuffix
			} else {
				line = truncateANSI(base, max(1, effectiveWidth-visibleWidth(shortSuffix)), p) + shortSuffix
			}
		} else {
			line = base + pace7
		}
	default:
		lbl := fitANSICell(qPal.dim+shortGroupLabel(label)+p.reset, 3, p)
		c5 := colorForPct(fiveH.RemainingPct, qPal)
		c7 := colorForPct(weekly.RemainingPct, qPal)
		base := fmt.Sprintf("%s%s %s5h%s %s%.0f%%%s %s│%s %s7d%s %s%.0f%%%s %s%s%s",
			prefix, lbl,
			qPal.dim, p.reset, c5, fiveH.RemainingPct, p.reset,
			qPal.dim, p.reset,
			qPal.dim, p.reset, c7, weekly.RemainingPct, p.reset,
			qPal.dim, cd7, p.reset)
		if shortSuffix != "" {
			line = truncateANSI(base, max(1, effectiveWidth-visibleWidth(shortSuffix)), p) + shortSuffix
		} else {
			line = base
		}
	}
	return truncateANSI(line, effectiveWidth, p)
}

func formatMatrixSingleRow(prefix, label, winCode string, b *provider.Bucket, qPal, p palette, now time.Time, effectiveWidth int, suffix, shortSuffix string) string {
	cd := FormatCompactCountdown(b.ResetsAt, now)
	paceRes := rank.ComputePace(b.RemainingPct, b.Window, b.ResetsAt, now)
	paceText := ""
	switch paceRes.Status {
	case rank.PaceCritical, rank.PaceFast:
		paceText = renderCompactPaceCue(b, qPal, now)
		if effectiveWidth >= 88 && paceText != "" {
			paceText = fmt.Sprintf(" %s·%s%s", qPal.dim, p.reset, paceText)
		}
	case rank.PaceSurplus:
		if effectiveWidth >= 80 {
			paceText = fmt.Sprintf(" %s· surplus%s", qPal.dim, p.reset)
		}
	}

	var line string
	switch {
	case effectiveWidth >= 90:
		lbl := fitANSICell(qPal.dim+sanitizeSingleLine(label)+p.reset, 11, p)
		bar := RenderQuotaBarWidth(b.RemainingPct, 10, qPal)
		resetStr := formatCompactResetDisplay(b.ResetsAt, now, true)
		if resetStr == "" {
			resetStr = cd
		}
		base := fmt.Sprintf("%s%s %s%-2s%s %s  %s%s%s",
			prefix, lbl, qPal.dim, winCode, p.reset, bar, qPal.dim, resetStr, p.reset)
		if suffix != "" && visibleWidth(base)+visibleWidth(paceText)+visibleWidth(suffix) <= effectiveWidth {
			line = base + paceText + suffix
		} else if suffix != "" && visibleWidth(base)+visibleWidth(suffix) <= effectiveWidth {
			line = base + suffix
		} else if shortSuffix != "" {
			line = truncateANSI(base, max(1, effectiveWidth-visibleWidth(shortSuffix)), p) + shortSuffix
		} else {
			line = base + paceText
		}
	case effectiveWidth >= 66:
		lbl := fitANSICell(qPal.dim+sanitizeSingleLine(label)+p.reset, 10, p)
		bar := RenderQuotaBarWidth(b.RemainingPct, 8, qPal)
		base := fmt.Sprintf("%s%s %s%-2s%s %s %s%s%s",
			prefix, lbl, qPal.dim, winCode, p.reset, bar, qPal.dim, cd, p.reset)
		if suffix != "" && visibleWidth(base)+visibleWidth(paceText)+visibleWidth(suffix) <= effectiveWidth {
			line = base + paceText + suffix
		} else if suffix != "" && visibleWidth(base)+visibleWidth(suffix) <= effectiveWidth {
			line = base + suffix
		} else if shortSuffix != "" {
			line = truncateANSI(base, max(1, effectiveWidth-visibleWidth(shortSuffix)), p) + shortSuffix
		} else {
			line = base + paceText
		}
	default:
		lbl := fitANSICell(qPal.dim+shortGroupLabel(label)+p.reset, 4, p)
		bar := RenderQuotaBarWidth(b.RemainingPct, 6, qPal)
		base := fmt.Sprintf("%s%s %s%-2s%s %s %s%s%s",
			prefix, lbl, qPal.dim, winCode, p.reset, bar, qPal.dim, cd, p.reset)
		if shortSuffix != "" {
			if visibleWidth(base)+visibleWidth(shortSuffix) <= effectiveWidth {
				line = base + shortSuffix
			} else {
				line = truncateANSI(base, max(1, effectiveWidth-visibleWidth(shortSuffix)), p) + shortSuffix
			}
		} else {
			line = base + paceText
		}
	}
	return truncateANSI(line, effectiveWidth, p)
}

func renderBodyMatrix(
	visible []provider.Slot,
	cursor int,
	curRow int,
	rawBudget int,
	hasTermHeight bool,
	effectiveWidth int,
	p palette,
	now time.Time,
	layout *tuiLayout,
) windowBlocksResult {
	blocks := make([][]string, len(visible))
	for i, s := range visible {
		selected := i == cursor
		pointer := " "
		nameStyle := ""
		if s.Record.Disabled {
			nameStyle = p.dim
		}
		if selected {
			pointer = p.cyan + p.bold + "▸" + p.reset
			if s.Record.Disabled {
				nameStyle = p.dim + p.bold
			} else {
				nameStyle = p.bold
			}
		}
		provClean := sanitizeSingleLine(s.Record.Provider)
		provTag := RenderProviderTag(provClean, p)
		if s.Record.Disabled && p.dim != "" {
			provTag = p.dim + "[" + provClean + "]" + p.reset
		}
		provPad := ""
		provGap := "  "
		if effectiveWidth < 58 {
			provGap = " "
		} else if len(provClean) < 6 {
			provPad = strings.Repeat(" ", 6-len(provClean))
		}
		prefix := fmt.Sprintf("%s %s%d.%s %s%s%s", pointer, p.dim, i+1, p.reset, provTag, provPad, provGap)

		var badges []string
		if planBadge := RenderPlanBadge(sanitizeSingleLine(s.Record.Plan), sanitizeSingleLine(s.Record.AuthMethod), p); planBadge != "" && effectiveWidth >= 56 {
			badges = append(badges, planBadge)
		}
		if s.Record.Priority > 0 {
			badges = append(badges, fmt.Sprintf("%s[p%d]%s", p.cyan, s.Record.Priority, p.reset))
		}
		if s.Active {
			if effectiveWidth < 52 {
				badges = append(badges, p.green+"●"+p.reset)
			} else {
				badges = append(badges, p.green+"● active"+p.reset)
			}
		}
		if s.Record.Quarantined {
			badges = append(badges, p.red+"[quarantined]"+p.reset)
		}
		if s.Record.Disabled {
			badges = append(badges, p.dim+"[disabled]"+p.reset)
		}
		badgeSuffix := ""
		if len(badges) > 0 {
			badgeSuffix = " " + strings.Join(badges, " ")
		}
		availName := effectiveWidth - visibleWidth(prefix) - visibleWidth(badgeSuffix)
		if availName < 8 {
			availName = 8
		}
		name := slotCleanName(s, availName)
		headerRow := truncateANSI(fmt.Sprintf("%s%s%s%s%s", prefix, nameStyle, name, p.reset, badgeSuffix), effectiveWidth, p)

		qLines := formatMatrixQuotaLines(s, selected, p, now, effectiveWidth)
		blk := make([]string, 0, 1+len(qLines))
		blk = append(blk, headerRow)
		blk = append(blk, qLines...)
		blocks[i] = blk
	}

	return renderWindowedBlocks(
		blocks,
		cursor,
		curRow,
		rawBudget,
		hasTermHeight,
		effectiveWidth,
		true,
		3,
		func(i int, sel bool) []string {
			return []string{buildCompactAccountRow(i, visible[i], sel, p, now, effectiveWidth)}
		},
		p,
		layout,
	)
}

// ============================================================================
// Layout 2: TABLE (Aligned 1-Line-Per-Account Scannable Table)
// ============================================================================

func renderBodyTable(
	visible []provider.Slot,
	cursor int,
	curRow int,
	rawBudget int,
	hasTermHeight bool,
	effectiveWidth int,
	p palette,
	now time.Time,
	layout *tuiLayout,
) windowBlocksResult {
	var headerLine string
	var ruleLine string
	idxW := max(2, len(strconv.Itoa(len(visible))))
	extraIdx := idxW - 2
	useHeader := !hasTermHeight || rawBudget >= 4

	switch {
	case effectiveWidth >= 108:
		acctW := effectiveWidth - 82 - extraIdx
		if acctW < 20 {
			acctW = 20
		}
		if acctW > 28 {
			acctW = 28
		}
		otherW := effectiveWidth - acctW - 55 - extraIdx
		if otherW < 22 {
			otherW = 22
		}
		headerLine = fmt.Sprintf("%s %*s  %-4s %-*s  %-20s  %-*s  %-7s %-11s%s",
			p.dim, idxW, "#", "PROV", acctW, "ACCOUNT", "BINDING QUOTA", otherW, "OTHER WINDOWS", "RESET", "PACE", p.reset)
	case effectiveWidth >= 76:
		acctW := effectiveWidth - 52 - extraIdx
		if acctW < 16 {
			acctW = 16
		}
		headerLine = fmt.Sprintf("%s %*s  %-4s %-*s  %-20s  %-7s %-10s%s",
			p.dim, idxW, "#", "PROV", acctW, "ACCOUNT", "BINDING QUOTA", "RESET", "PACE", p.reset)
	case effectiveWidth >= 54:
		acctW := effectiveWidth - 31 - extraIdx
		if acctW < 12 {
			acctW = 12
		}
		headerLine = fmt.Sprintf("%s %*s  %-*s  %-15s %-6s%s",
			p.dim, idxW, "#", acctW, "ACCOUNT", "QUOTA", "RESET", p.reset)
	default:
		acctW := effectiveWidth - 20 - extraIdx
		if acctW < 10 {
			acctW = 10
		}
		headerLine = fmt.Sprintf("%s %*s  %-*s %-12s%s",
			p.dim, idxW, "#", acctW, "ACCOUNT", "QUOTA", p.reset)
	}
	headerLine = truncateANSI(headerLine, effectiveWidth, p)
	ruleLine = fmt.Sprintf("%s%s%s", p.dim, strings.Repeat("─", effectiveWidth), p.reset)

	var prefixLines []string
	listBudget := rawBudget
	if useHeader {
		prefixLines = []string{headerLine, ruleLine}
		curRow += 2
		listBudget -= 2
	}

	blocks := make([][]string, len(visible))
	for i, s := range visible {
		selected := i == cursor
		blocks[i] = []string{formatTableRow(i, idxW, s, selected, p, now, effectiveWidth)}
	}

	res := renderWindowedBlocks(
		blocks,
		cursor,
		curRow,
		listBudget,
		hasTermHeight,
		effectiveWidth,
		false,
		0,
		nil,
		p,
		layout,
	)
	if len(prefixLines) > 0 {
		res.lines = append(prefixLines, res.lines...)
	}
	return res
}

func formatTableRow(i, idxW int, s provider.Slot, selected bool, p palette, now time.Time, effectiveWidth int) string {
	qPal := paletteForSlot(s, p)
	bind := computeSlotBindingInfo(s, now)
	extraIdx := max(0, idxW-2)

	pointer := " "
	nameStyle := ""
	if s.Record.Disabled {
		nameStyle = p.dim
	}
	if selected {
		pointer = p.cyan + p.bold + "▸" + p.reset
		if s.Record.Disabled {
			nameStyle = p.dim + p.bold
		} else {
			nameStyle = p.bold
		}
	}
	idxStr := fmt.Sprintf("%s%*d%s", p.dim, idxW, i+1, p.reset)

	statusDot := ""
	if s.Active {
		statusDot = " " + p.green + "●" + p.reset
	}
	if s.Record.Disabled {
		statusDot += " " + p.dim + "[off]" + p.reset
	} else if s.Record.Quarantined {
		statusDot += " " + p.red + "[q]" + p.reset
	}

	resetCell := qPal.dim + "-" + p.reset
	if bind.hasQuota && bind.resetsAt != nil {
		resetCell = qPal.dim + FormatCompactCountdown(bind.resetsAt, now) + p.reset
	}
	staleShort := ""
	if bind.stale {
		staleShort = qPal.amber + " (s)" + p.reset
	}

	var bindingCell string
	if bind.hasQuota {
		switch {
		case effectiveWidth >= 76:
			if bind.stale {
				bar := RenderQuotaBarWidth(bind.remPct, 4, qPal)
				tagMax := max(2, 20-visibleWidth(bar)-1-visibleWidth(staleShort))
				tag := truncateDisplayWidth(bind.shortTag, tagMax)
				bindingCell = fmt.Sprintf("%s %s%s%s%s", bar, qPal.dim, tag, p.reset, staleShort)
			} else {
				bindingCell = fmt.Sprintf("%s %s%s%s", RenderQuotaBarWidth(bind.remPct, 6, qPal), qPal.dim, bind.shortTag, p.reset)
			}
		case effectiveWidth >= 54:
			if bind.stale {
				bindingCell = RenderQuotaBarWidth(bind.remPct, 4, qPal) + staleShort
			} else {
				bindingCell = RenderQuotaBarWidth(bind.remPct, 5, qPal)
			}
		default:
			c := colorForPct(bind.remPct, qPal)
			cd := ""
			if bind.resetsAt != nil {
				cd = " " + qPal.dim + FormatCompactCountdown(bind.resetsAt, now) + p.reset
			}
			if bind.stale {
				bindingCell = fmt.Sprintf("%s%3.0f%%%s%s%s", c, bind.remPct, p.reset, staleShort, cd)
			} else {
				bindingCell = fmt.Sprintf("%s%3.0f%%%s %s%s%s%s", c, bind.remPct, p.reset, qPal.dim, bind.shortTag, p.reset, cd)
			}
		}
	} else {
		col := qPal.amber
		if s.Quota == nil || s.Quota.Source == "loading" {
			col = qPal.dim
		}
		bindingCell = col + truncateDisplayWidth(bind.reasonText, 18) + p.reset
	}

	switch {
	case effectiveWidth >= 108:
		acctW := effectiveWidth - 82 - extraIdx
		if acctW < 20 {
			acctW = 20
		}
		if acctW > 28 {
			acctW = 28
		}
		otherW := effectiveWidth - acctW - 55 - extraIdx
		if otherW < 22 {
			otherW = 22
		}
		provCell := fitANSICell(renderShortProviderTag(s.Record.Provider, s.Record.Disabled, p), 4, p)
		nameMax := acctW - visibleWidth(statusDot)
		if nameMax < 6 {
			nameMax = 6
		}
		acctCell := fitANSICell(nameStyle+slotCleanName(s, nameMax)+p.reset+statusDot, acctW, p)
		bindCell := fitANSICell(bindingCell, 20, p)
		otherRaw := "-"
		if bind.hasQuota && bind.otherText != "" {
			otherRaw = bind.otherText
		}
		otherCell := fitANSICell(qPal.dim+otherRaw+p.reset, otherW, p)
		if bind.stale {
			staleFull := fmt.Sprintf(" %s(stale)%s", qPal.amber, p.reset)
			maxOther := max(1, otherW-visibleWidth(staleFull))
			otherCell = fitANSICell(truncateANSI(qPal.dim+otherRaw+p.reset, maxOther, p)+staleFull, otherW, p)
		}
		resetFit := fitANSICell(resetCell, 7, p)
		paceCell := qPal.dim + "-" + p.reset
		if bind.hasQuota {
			paceCell = formatPaceShortCell(bind.pace, qPal)
		}
		paceFit := fitANSICell(paceCell, 11, p)
		return truncateANSI(fmt.Sprintf("%s%s  %s %s  %s  %s  %s %s",
			pointer, idxStr, provCell, acctCell, bindCell, otherCell, resetFit, paceFit), effectiveWidth, p)

	case effectiveWidth >= 76:
		acctW := effectiveWidth - 52 - extraIdx
		if acctW < 16 {
			acctW = 16
		}
		provCell := fitANSICell(renderShortProviderTag(s.Record.Provider, s.Record.Disabled, p), 4, p)
		nameMax := acctW - visibleWidth(statusDot)
		if nameMax < 6 {
			nameMax = 6
		}
		acctCell := fitANSICell(nameStyle+slotCleanName(s, nameMax)+p.reset+statusDot, acctW, p)
		bindCell := fitANSICell(bindingCell, 20, p)
		resetFit := fitANSICell(resetCell, 7, p)
		paceCell := qPal.dim + "-" + p.reset
		if bind.hasQuota {
			paceCell = formatPaceShortCell(bind.pace, qPal)
		}
		paceFit := fitANSICell(paceCell, 10, p)
		return truncateANSI(fmt.Sprintf("%s%s  %s %s  %s  %s %s",
			pointer, idxStr, provCell, acctCell, bindCell, resetFit, paceFit), effectiveWidth, p)

	case effectiveWidth >= 54:
		acctW := effectiveWidth - 31 - extraIdx
		if acctW < 12 {
			acctW = 12
		}
		provPrefix := renderShortProviderTag(s.Record.Provider, s.Record.Disabled, p) + " "
		nameMax := acctW - visibleWidth(provPrefix) - visibleWidth(statusDot)
		if nameMax < 4 {
			nameMax = 4
		}
		acctCell := fitANSICell(provPrefix+nameStyle+slotCleanName(s, nameMax)+p.reset+statusDot, acctW, p)
		bindCell := fitANSICell(bindingCell, 15, p)
		resetFit := fitANSICell(resetCell, 6, p)
		return truncateANSI(fmt.Sprintf("%s%s  %s  %s %s", pointer, idxStr, acctCell, bindCell, resetFit), effectiveWidth, p)

	default:
		acctW := effectiveWidth - 20 - extraIdx
		if acctW < 10 {
			acctW = 10
		}
		provPrefix := renderShortProviderTag(s.Record.Provider, s.Record.Disabled, p) + " "
		nameMax := acctW - visibleWidth(provPrefix) - visibleWidth(statusDot)
		if nameMax < 4 {
			nameMax = 4
		}
		acctCell := fitANSICell(provPrefix+nameStyle+slotCleanName(s, nameMax)+p.reset+statusDot, acctW, p)
		bindCell := fitANSICell(bindingCell, 12, p)
		return truncateANSI(fmt.Sprintf("%s%s  %s %s", pointer, idxStr, acctCell, bindCell), effectiveWidth, p)
	}
}

// ============================================================================
// Layout 3: SPLIT (Master-Detail Inspector)
// ============================================================================

func renderRoundedBox(titleLeft, titleRight string, innerLines []string, boxW int, borderColor string, p palette) []string {
	if boxW < 8 {
		boxW = 8
	}
	innerW := boxW - 2
	// Top border: ╭─ titleLeft ───╮
	topFill := boxW - 2
	var top strings.Builder
	top.WriteString(borderColor)
	top.WriteString("╭")
	if titleLeft != "" {
		maxTitle := innerW - 3
		if maxTitle < 2 {
			maxTitle = 2
		}
		t := truncateANSI(titleLeft, maxTitle, p)
		tw := visibleWidth(t)
		top.WriteString("─ ")
		top.WriteString(p.reset)
		top.WriteString(t)
		top.WriteString(borderColor)
		top.WriteString(" ")
		rem := topFill - tw - 3
		if rem > 0 {
			top.WriteString(strings.Repeat("─", rem))
		}
	} else {
		top.WriteString(strings.Repeat("─", topFill))
	}
	top.WriteString("╮")
	top.WriteString(p.reset)

	out := make([]string, 0, len(innerLines)+2)
	out = append(out, top.String())

	for _, line := range innerLines {
		if line == "__BOX_DIVIDER__" {
			out = append(out, fmt.Sprintf("%s├%s┤%s", borderColor, strings.Repeat("─", innerW), p.reset))
			continue
		}
		cell := fitANSICell(line, innerW, p)
		out = append(out, fmt.Sprintf("%s│%s%s%s│%s", borderColor, p.reset, cell, borderColor, p.reset))
	}

	// Bottom border: ╰─── titleRight ─╯
	var bot strings.Builder
	bot.WriteString(borderColor)
	bot.WriteString("╰")
	if titleRight != "" {
		maxFoot := innerW - 3
		if maxFoot < 2 {
			maxFoot = 2
		}
		tr := truncateANSI(titleRight, maxFoot, p)
		trw := visibleWidth(tr)
		rem := topFill - trw - 3
		if rem > 0 {
			bot.WriteString(strings.Repeat("─", rem))
		}
		bot.WriteString(" ")
		bot.WriteString(p.reset)
		bot.WriteString(tr)
		bot.WriteString(borderColor)
		bot.WriteString(" ─")
	} else {
		bot.WriteString(strings.Repeat("─", topFill))
	}
	bot.WriteString("╯")
	bot.WriteString(p.reset)
	out = append(out, bot.String())
	return out
}

func buildInspectorCard(s provider.Slot, boxW int, maxInnerLines int, p palette, now time.Time) []string {
	qPal := paletteForSlot(s, p)
	innerW := boxW - 2
	contentW := innerW - 2 // 1-space left & right margin inside box
	if contentW < 8 {
		contentW = 8
	}

	provClean := sanitizeSingleLine(s.Record.Provider)
	provTag := RenderProviderTag(provClean, p)
	name := slotCleanName(s, contentW)

	var statusBadges []string
	if pb := RenderPlanBadge(sanitizeSingleLine(s.Record.Plan), sanitizeSingleLine(s.Record.AuthMethod), p); pb != "" {
		statusBadges = append(statusBadges, pb)
	}
	if s.Record.Priority > 0 {
		statusBadges = append(statusBadges, fmt.Sprintf("%s[p%d]%s", p.cyan, s.Record.Priority, p.reset))
	}
	if s.Active {
		statusBadges = append(statusBadges, p.green+"● active"+p.reset)
	}
	if s.Record.Quarantined {
		statusBadges = append(statusBadges, p.red+"[quarantined]"+p.reset)
	}
	if s.Record.Disabled {
		statusBadges = append(statusBadges, p.dim+"[disabled]"+p.reset)
	}

	var inner []string
	// Identity line
	identLine := fmt.Sprintf(" %s  %s%s%s", provTag, p.bold, name, p.reset)
	if len(statusBadges) > 0 {
		withBadges := identLine + " " + strings.Join(statusBadges, " ")
		if visibleWidth(withBadges) <= innerW {
			inner = append(inner, withBadges)
		} else {
			inner = append(inner, identLine)
			inner = append(inner, " "+strings.Join(statusBadges, " "))
		}
	} else {
		inner = append(inner, identLine)
	}

	// Binding headline
	bind := computeSlotBindingInfo(s, now)
	if bind.hasQuota {
		c := colorForPct(bind.remPct, qPal)
		bindLine := fmt.Sprintf(" %sBinding:%s %s%.0f%%%s %s(%s)%s",
			p.dim, p.reset, c+p.bold, bind.remPct, p.reset, p.dim, bind.fullTag, p.reset)
		if bind.resetsAt != nil {
			bindLine += fmt.Sprintf("  %s· resets %s%s", p.dim, FormatCountdown(bind.resetsAt, now), p.reset)
		}
		if paceStr := bind.pace.FormatPaceBadge(); paceStr != "" {
			pCol := qPal.dim
			switch bind.pace.Status {
			case rank.PaceCritical:
				pCol = qPal.red
			case rank.PaceFast:
				pCol = qPal.amber
			}
			cand := bindLine + fmt.Sprintf("  %s· %s%s", pCol, paceStr, p.reset)
			if visibleWidth(cand) <= innerW {
				bindLine = cand
			}
		}
		inner = append(inner, bindLine)
	} else {
		col := qPal.amber
		if s.Quota == nil || s.Quota.Source == "loading" {
			col = qPal.dim
		}
		inner = append(inner, fmt.Sprintf(" %s%s%s", col, bind.reasonText, p.reset))
	}

	// Detailed quota lines inside inspector
	if s.Quota != nil && len(s.Quota.Buckets) > 0 && !isPayGoQuota(s.Quota) {
		inner = append(inner, "__BOX_DIVIDER__")
		groups := groupQuotaBuckets(s.Record.Provider, s.Quota.Buckets)
		for _, g := range groups {
			type winPair struct {
				code   string
				bucket *provider.Bucket
			}
			var wins []winPair
			if g.fiveH != nil {
				wins = append(wins, winPair{"5h", g.fiveH})
			}
			if g.weekly != nil {
				wins = append(wins, winPair{"7d", g.weekly})
			}
			for _, ob := range g.other {
				wc := windowShortCode(ob.Window)
				if wc == "" {
					wc = truncateDisplayWidth(sanitizeSingleLine(ob.ID), 4)
				}
				wins = append(wins, winPair{wc, ob})
			}
			for wi, wp := range wins {
				lbl := ""
				if wi == 0 {
					lbl = g.label
				}
				barW := 10
				if contentW < 48 {
					barW = 6
				} else if contentW < 58 {
					barW = 8
				}
				lblW := 10
				if contentW < 44 {
					lblW = 8
				}
				lblFit := fitANSICell(qPal.dim+sanitizeSingleLine(lbl)+p.reset, lblW, p)
				bar := RenderQuotaBarWidth(wp.bucket.RemainingPct, barW, qPal)
				line := fmt.Sprintf(" %s %s%-2s%s %s", lblFit, qPal.dim, wp.code, p.reset, bar)
				withAbs := contentW >= 54
				resetStr := formatCompactResetDisplay(wp.bucket.ResetsAt, now, withAbs)
				if resetStr != "" {
					cand := line + fmt.Sprintf(" %s%s%s", qPal.dim, resetStr, p.reset)
					if visibleWidth(cand) <= innerW {
						line = cand
					} else if withAbs {
						shortR := formatCompactResetDisplay(wp.bucket.ResetsAt, now, false)
						candS := line + fmt.Sprintf(" %s%s%s", qPal.dim, shortR, p.reset)
						if visibleWidth(candS) <= innerW {
							line = candS
						}
					}
				}
				if pc := renderCompactPaceCue(wp.bucket, qPal, now); pc != "" {
					cand := line + pc
					if visibleWidth(cand) <= innerW {
						line = cand
					}
				}
				inner = append(inner, line)
			}
		}
		if s.Quota.Stale {
			inner = append(inner, fmt.Sprintf(" %s%s%s", qPal.amber, FormatQuotaReason(s.Quota, now), p.reset))
		}
	}

	if maxInnerLines > 0 && len(inner) > maxInnerLines {
		clipped := append([]string(nil), inner[:maxInnerLines]...)
		if s.Quota != nil && s.Quota.Stale {
			clipped[maxInnerLines-1] = fmt.Sprintf(" %s… (stale)%s", qPal.amber, p.reset)
		} else {
			clipped[maxInnerLines-1] = fmt.Sprintf(" %s…%s", p.dim, p.reset)
		}
		inner = clipped
	}

	title := fmt.Sprintf("%sInspector%s", p.cyan+p.bold, p.reset)
	foot := ""
	if s.Quota != nil && !s.Quota.FetchedAt.IsZero() {
		foot = fmt.Sprintf("%supdated %s%s", p.dim, FormatAge(s.Quota.FetchedAt, now), p.reset)
	}
	borderColor := p.cyan
	if s.Record.Disabled {
		borderColor = p.dim
	}
	return renderRoundedBox(title, foot, inner, boxW, borderColor, p)
}

func renderBodySplit(
	visible []provider.Slot,
	cursor int,
	curRow int,
	rawBudget int,
	hasTermHeight bool,
	effectiveWidth int,
	p palette,
	now time.Time,
	layout *tuiLayout,
) windowBlocksResult {
	cur := cursor
	if cur < 0 || cur >= len(visible) {
		cur = 0
	}
	sideBySide := effectiveWidth >= 94 && (!hasTermHeight || rawBudget >= 9)

	if sideBySide {
		leftW := effectiveWidth * 44 / 100
		if leftW < 38 {
			leftW = 38
		}
		if leftW > 52 {
			leftW = 52
		}
		rightW := effectiveWidth - leftW - 3 // " │ " separator
		if rightW < 38 {
			rightW = 38
			leftW = effectiveWidth - rightW - 3
		}

		// Build compact 1-line list on the left pane with exact windowing.
		startIdx, endIdx := 0, len(visible)
		if hasTermHeight && rawBudget > 0 && len(visible) > rawBudget {
			windowRows := func(a, b int) int {
				r := b - a
				if a > 0 {
					r++
				}
				if b < len(visible) {
					r++
				}
				return r
			}
			startIdx, endIdx = cur, cur+1
			for {
				grown := false
				if endIdx < len(visible) && windowRows(startIdx, endIdx+1) <= rawBudget {
					endIdx++
					grown = true
				}
				if startIdx > 0 && windowRows(startIdx-1, endIdx) <= rawBudget {
					startIdx--
					grown = true
				}
				if !grown {
					break
				}
			}
		}

		var leftLines []string
		row := curRow
		if startIdx > 0 {
			upLine := fitANSICell(fmt.Sprintf("  %s↑ %d more above%s", p.dim, startIdx, p.reset), leftW, p)
			layout.addBoxRange(row, 1, 1, leftW, tuiHitTarget{kind: hitScrollUp, index: startIdx - 1})
			leftLines = append(leftLines, upLine)
			row++
		}
		for i := startIdx; i < endIdx; i++ {
			rowStr := buildCompactAccountRow(i, visible[i], i == cur, p, now, leftW)
			leftLines = append(leftLines, fitANSICell(rowStr, leftW, p))
			layout.addBoxRange(row, 1, 1, leftW, tuiHitTarget{kind: hitAccount, index: i})
			row++
		}
		if endIdx < len(visible) {
			downLine := fitANSICell(fmt.Sprintf("  %s↓ %d more below%s", p.dim, len(visible)-endIdx, p.reset), leftW, p)
			layout.addBoxRange(row, 1, 1, leftW, tuiHitTarget{kind: hitScrollDown, index: endIdx})
			leftLines = append(leftLines, downLine)
		}

		maxRightInner := 0
		if hasTermHeight && rawBudget > 2 {
			maxRightInner = rawBudget - 2
		}
		rightLines := buildInspectorCard(visible[cur], rightW, maxRightInner, p, now)

		height := len(leftLines)
		if len(rightLines) > height {
			height = len(rightLines)
		}
		blankLeft := strings.Repeat(" ", leftW)
		sep := fmt.Sprintf(" %s│%s ", p.dim, p.reset)
		merged := make([]string, height)
		for r := 0; r < height; r++ {
			l := blankLeft
			if r < len(leftLines) {
				l = leftLines[r]
			}
			rt := ""
			if r < len(rightLines) {
				rt = rightLines[r]
			}
			merged[r] = l + sep + rt
		}
		return windowBlocksResult{
			lines:           merged,
			nextRow:         curRow + height,
			visibleAccounts: endIdx - startIdx,
		}
	}

	// Stacked top/bottom split for narrow or short viewports.
	maxInspInner := 0
	if hasTermHeight {
		// Reserve at least 3 rows for the list (or len(visible) if fewer).
		minList := len(visible)
		if minList > 3 {
			minList = 3
		}
		availForInsp := rawBudget - minList - 1 // 1 spacer line
		if availForInsp < 4 {
			availForInsp = 4
		}
		maxInspInner = availForInsp - 2
		if maxInspInner < 2 {
			maxInspInner = 2
		}
	}
	inspLines := buildInspectorCard(visible[cur], effectiveWidth, maxInspInner, p, now)

	// If terminal is extremely short and inspector + 1 list row won't fit, omit inspector gracefully.
	showInsp := !hasTermHeight || len(inspLines)+2 <= rawBudget
	listBudget := rawBudget
	if showInsp && hasTermHeight {
		listBudget = rawBudget - len(inspLines) - 1
	}

	blocks := make([][]string, len(visible))
	for i, s := range visible {
		blocks[i] = []string{buildCompactAccountRow(i, s, i == cur, p, now, effectiveWidth)}
	}
	res := renderWindowedBlocks(
		blocks,
		cur,
		curRow,
		listBudget,
		hasTermHeight,
		effectiveWidth,
		false,
		0,
		nil,
		p,
		layout,
	)
	if showInsp {
		res.lines = append(res.lines, "")
		res.lines = append(res.lines, inspLines...)
		res.nextRow += 1 + len(inspLines)
	}
	return res
}

// ============================================================================
// Layout 4: CARDS (Bordered Bento Cards / 2-Column Responsive Grid)
// ============================================================================

func buildBentoCard(idx int, s provider.Slot, selected bool, cardW int, p palette, now time.Time) []string {
	qPal := paletteForSlot(s, p)
	innerW := cardW - 2
	contentW := innerW - 2
	if contentW < 10 {
		contentW = 10
	}

	pointer := ""
	nameStyle := ""
	if s.Record.Disabled {
		nameStyle = p.dim
	}
	if selected {
		pointer = p.cyan + p.bold + "▸ " + p.reset
		if s.Record.Disabled {
			nameStyle = p.dim + p.bold
		} else {
			nameStyle = p.bold
		}
	}
	provShort := renderShortProviderTag(s.Record.Provider, s.Record.Disabled, p)
	dot := ""
	if s.Active {
		dot = " " + p.green + "●" + p.reset
	}
	if s.Record.Disabled {
		dot += " " + p.dim + "[off]" + p.reset
	} else if s.Record.Quarantined {
		dot += " " + p.red + "[q]" + p.reset
	}
	titlePrefix := fmt.Sprintf("%s%s%d.%s %s %s·%s ", pointer, p.dim, idx+1, p.reset, provShort, p.dim, p.reset)
	availName := (innerW - 3) - visibleWidth(titlePrefix) - visibleWidth(dot)
	if availName < 5 {
		availName = 5
	}
	titleLeft := fmt.Sprintf("%s%s%s%s%s", titlePrefix, nameStyle, slotCleanName(s, availName), p.reset, dot)

	var inner []string
	q := s.Quota
	if q == nil || len(q.Buckets) == 0 || isPayGoQuota(q) {
		col := qPal.amber
		if q == nil || q.Source == "loading" {
			col = qPal.dim
		}
		inner = append(inner, fmt.Sprintf(" %s%s%s", col, FormatQuotaReason(q, now), p.reset))
	} else {
		groups := groupQuotaBuckets(s.Record.Provider, q.Buckets)
		for _, g := range groups {
			if g.fiveH != nil && g.weekly != nil {
				cd7 := FormatCompactCountdown(g.weekly.ResetsAt, now)
				c5 := colorForPct(g.fiveH.RemainingPct, qPal)
				lblW := 10
				barW := 6
				if contentW < 42 {
					lblW = 4
					barW = 4
				} else if contentW < 48 {
					lblW = 8
					barW = 5
				}
				lblText := g.label
				if lblW <= 4 {
					lblText = shortGroupLabel(g.label)
				}
				lbl := fitANSICell(qPal.dim+sanitizeSingleLine(lblText)+p.reset, lblW, p)
				bar7 := RenderQuotaBarWidth(g.weekly.RemainingPct, barW, qPal)
				paceCue := renderCompactPaceCue(g.weekly, qPal, now)
				line := fmt.Sprintf(" %s %s5h%s %s%3.0f%%%s %s│%s %s7d%s %s %s%s%s",
					lbl,
					qPal.dim, p.reset, c5, g.fiveH.RemainingPct, p.reset,
					qPal.dim, p.reset,
					qPal.dim, p.reset, bar7, qPal.dim, cd7, p.reset)
				if paceCue != "" && visibleWidth(line)+visibleWidth(paceCue) <= innerW {
					line += paceCue
				}
				inner = append(inner, line)
				continue
			}
			b := g.weekly
			winCode := "7d"
			if b == nil && g.fiveH != nil {
				b = g.fiveH
				winCode = "5h"
			}
			if b == nil && len(g.other) > 0 {
				b = g.other[0]
				winCode = windowShortCode(b.Window)
			}
			if b != nil {
				lblW := 10
				barW := 10
				if contentW < 38 {
					lblW = 6
					barW = 6
				} else if contentW < 46 {
					lblW = 8
					barW = 8
				}
				lbl := fitANSICell(qPal.dim+sanitizeSingleLine(g.label)+p.reset, lblW, p)
				bar := RenderQuotaBarWidth(b.RemainingPct, barW, qPal)
				cd := FormatCompactCountdown(b.ResetsAt, now)
				paceCue := renderCompactPaceCue(b, qPal, now)
				line := fmt.Sprintf(" %s %s%-2s%s %s %s%s%s%s", lbl, qPal.dim, winCode, p.reset, bar, qPal.dim, cd, p.reset, paceCue)
				inner = append(inner, line)
			}
		}
	}
	if len(inner) == 0 {
		inner = append(inner, fmt.Sprintf(" %s-%s", p.dim, p.reset))
	}

	// Footer right: prioritize stale indicator first so narrow truncation never hides stale data.
	var footParts []string
	bind := computeSlotBindingInfo(s, now)
	if bind.hasQuota && bind.stale {
		footParts = append(footParts, qPal.amber+"stale"+p.reset)
	}
	if plan := strings.TrimSpace(sanitizeSingleLine(s.Record.Plan)); plan != "" {
		footParts = append(footParts, p.dim+strings.ToLower(plan)+p.reset)
	}
	if bind.hasQuota {
		switch bind.pace.Status {
		case rank.PaceCritical, rank.PaceFast:
			footParts = append(footParts, formatPaceShortCell(bind.pace, qPal))
		case rank.PaceSurplus:
			if !bind.stale {
				footParts = append(footParts, qPal.dim+"surplus"+p.reset)
			}
		}
	}
	titleRight := strings.Join(footParts, p.dim+" · "+p.reset)

	borderColor := p.dim
	if selected {
		borderColor = p.cyan + p.bold
	} else if s.Active && !s.Record.Disabled {
		borderColor = p.green
	}
	return renderRoundedBox(titleLeft, titleRight, inner, cardW, borderColor, p)
}

// padCardHeight inserts blank bordered interior lines right above the bottom border so
// paired cards in a 2-column row share identical height.
func padCardHeight(card []string, targetHeight int, cardW int, borderColor string, p palette) []string {
	if len(card) >= targetHeight || len(card) < 2 {
		return card
	}
	innerW := cardW - 2
	emptyRow := fmt.Sprintf("%s│%s%s%s│%s", borderColor, p.reset, strings.Repeat(" ", innerW), borderColor, p.reset)
	out := make([]string, 0, targetHeight)
	out = append(out, card[:len(card)-1]...)
	for len(out) < targetHeight-1 {
		out = append(out, emptyRow)
	}
	out = append(out, card[len(card)-1])
	return out
}

func renderBodyCards(
	visible []provider.Slot,
	cursor int,
	curRow int,
	rawBudget int,
	hasTermHeight bool,
	effectiveWidth int,
	p palette,
	now time.Time,
	layout *tuiLayout,
) windowBlocksResult {
	cur := cursor
	if cur < 0 || cur >= len(visible) {
		cur = 0
	}

	cols := 1
	gap := 0
	cardW := effectiveWidth
	if effectiveWidth >= 92 && len(visible) > 1 {
		cols = 2
		gap = 2
		cardW = (effectiveWidth - gap) / 2
	}

	type cardRow struct {
		indices []int
		lines   []string
		height  int
	}
	var rows []cardRow
	curCardRow := 0
	for i := 0; i < len(visible); i += cols {
		if cols == 1 || i+1 >= len(visible) {
			c := buildBentoCard(i, visible[i], i == cur, cardW, p, now)
			if i == cur {
				curCardRow = len(rows)
			}
			rows = append(rows, cardRow{indices: []int{i}, lines: c, height: len(c)})
			continue
		}
		leftIdx, rightIdx := i, i+1
		if leftIdx == cur || rightIdx == cur {
			curCardRow = len(rows)
		}
		leftCard := buildBentoCard(leftIdx, visible[leftIdx], leftIdx == cur, cardW, p, now)
		rightCard := buildBentoCard(rightIdx, visible[rightIdx], rightIdx == cur, cardW, p, now)
		h := len(leftCard)
		if len(rightCard) > h {
			h = len(rightCard)
		}
		leftBorder := p.dim
		if leftIdx == cur {
			leftBorder = p.cyan + p.bold
		} else if visible[leftIdx].Active && !visible[leftIdx].Record.Disabled {
			leftBorder = p.green
		}
		rightBorder := p.dim
		if rightIdx == cur {
			rightBorder = p.cyan + p.bold
		} else if visible[rightIdx].Active && !visible[rightIdx].Record.Disabled {
			rightBorder = p.green
		}
		leftCard = padCardHeight(leftCard, h, cardW, leftBorder, p)
		rightCard = padCardHeight(rightCard, h, cardW, rightBorder, p)
		sep := strings.Repeat(" ", gap)
		merged := make([]string, h)
		for r := 0; r < h; r++ {
			merged[r] = leftCard[r] + sep + rightCard[r]
		}
		rows = append(rows, cardRow{indices: []int{leftIdx, rightIdx}, lines: merged, height: h})
	}

	// Window by card rows around curCardRow.
	startRow, endRow := 0, len(rows)
	if hasTermHeight {
		windowHeight := func(a, b int) int {
			total := 0
			for k := a; k < b; k++ {
				total += rows[k].height
			}
			if a > 0 {
				total++
			}
			if b < len(rows) {
				total++
			}
			return total
		}
		if windowHeight(0, len(rows)) > rawBudget {
			startRow, endRow = curCardRow, curCardRow+1
			for {
				grown := false
				if endRow < len(rows) && windowHeight(startRow, endRow+1) <= rawBudget {
					endRow++
					grown = true
				}
				if startRow > 0 && windowHeight(startRow-1, endRow) <= rawBudget {
					startRow--
					grown = true
				}
				if !grown {
					break
				}
			}
			// If even a single card row exceeds ultra-short rawBudget, fall back to compact rows so screen never clips.
			if windowHeight(startRow, endRow) > rawBudget {
				blocks := make([][]string, len(visible))
				for i, s := range visible {
					blocks[i] = []string{buildCompactAccountRow(i, s, i == cur, p, now, effectiveWidth)}
				}
				return renderWindowedBlocks(blocks, cur, curRow, rawBudget, hasTermHeight, effectiveWidth, false, 0, nil, p, layout)
			}
		}
	}

	var bodyLines []string
	visibleAccts := 0
	if startRow > 0 {
		hiddenAbove := 0
		for k := 0; k < startRow; k++ {
			hiddenAbove += len(rows[k].indices)
		}
		upLine := fmt.Sprintf("  %s↑ %d more above%s", p.dim, hiddenAbove, p.reset)
		upRows := physicalRows([]string{upLine}, effectiveWidth)
		prevIdx := rows[startRow-1].indices[len(rows[startRow-1].indices)-1]
		layout.addRowRange(curRow, upRows, effectiveWidth, tuiHitTarget{kind: hitScrollUp, index: prevIdx})
		bodyLines = append(bodyLines, upLine)
		curRow += upRows
	}

	for r := startRow; r < endRow; r++ {
		cr := rows[r]
		visibleAccts += len(cr.indices)
		if len(cr.indices) == 1 {
			layout.addBoxRange(curRow, cr.height, 1, cardW, tuiHitTarget{kind: hitAccount, index: cr.indices[0]})
		} else {
			layout.addBoxRange(curRow, cr.height, 1, cardW, tuiHitTarget{kind: hitAccount, index: cr.indices[0]})
			layout.addBoxRange(curRow, cr.height, cardW+gap+1, cardW*2+gap, tuiHitTarget{kind: hitAccount, index: cr.indices[1]})
		}
		bodyLines = append(bodyLines, cr.lines...)
		curRow += cr.height
	}

	if endRow < len(rows) {
		hiddenBelow := 0
		for k := endRow; k < len(rows); k++ {
			hiddenBelow += len(rows[k].indices)
		}
		downLine := fmt.Sprintf("  %s↓ %d more below%s", p.dim, hiddenBelow, p.reset)
		downRows := physicalRows([]string{downLine}, effectiveWidth)
		nextIdx := rows[endRow].indices[0]
		layout.addRowRange(curRow, downRows, effectiveWidth, tuiHitTarget{kind: hitScrollDown, index: nextIdx})
		bodyLines = append(bodyLines, downLine)
		curRow += downRows
	}

	return windowBlocksResult{
		lines:           bodyLines,
		nextRow:         curRow,
		visibleAccounts: visibleAccts,
	}
}

// ============================================================================
// Layout 5: CLASSIC (Original v0.7.0 Full Vertical Detailed View)
// ============================================================================

func renderBodyClassic(
	visible []provider.Slot,
	cursor int,
	curRow int,
	rawBudget int,
	hasTermHeight bool,
	effectiveWidth int,
	p palette,
	now time.Time,
	layout *tuiLayout,
) windowBlocksResult {
	narrow := effectiveWidth < 66
	blocks := make([][]string, len(visible))
	for i, s := range visible {
		selected := i == cursor
		pointer := " "
		nameStyle := p.dim
		if s.Active && !s.Record.Disabled {
			nameStyle = ""
		}
		if selected {
			pointer = p.cyan + p.bold + "▸" + p.reset
			if s.Record.Disabled {
				nameStyle = p.dim + p.bold
			} else {
				nameStyle = p.bold
			}
		}
		provClean := sanitizeSingleLine(s.Record.Provider)
		provTag := RenderProviderTag(provClean, p)
		if s.Record.Disabled && p.dim != "" {
			provTag = p.dim + "[" + provClean + "]" + p.reset
		}
		provPad := ""
		provGap := "  "
		if effectiveWidth < 58 {
			provGap = " "
		} else if len(provClean) < 6 {
			provPad = strings.Repeat(" ", 6-len(provClean))
		}
		cleanAlias := sanitizeSingleLine(s.Record.Alias)
		name := sanitizeSingleLine(accountDisplayName(cleanAlias, sanitizeSingleLine(s.Record.Email), sanitizeSingleLine(s.Record.ID)))
		planBadge := RenderPlanBadge(sanitizeSingleLine(s.Record.Plan), sanitizeSingleLine(s.Record.AuthMethod), p)

		var badges []string
		if planBadge != "" {
			badges = append(badges, planBadge)
		}
		if s.Record.Priority > 0 {
			badges = append(badges, fmt.Sprintf("%s[p%d]%s", p.cyan, s.Record.Priority, p.reset))
		}
		if s.Active {
			badges = append(badges, p.green+"● active"+p.reset)
		}
		if s.Record.Quarantined {
			badges = append(badges, p.red+"[quarantined]"+p.reset)
		}
		if s.Record.Disabled {
			badges = append(badges, p.dim+"[disabled]"+p.reset)
		}
		prefix := fmt.Sprintf("%s %s%d.%s %s%s%s",
			pointer,
			p.dim, i+1, p.reset,
			provTag, provPad, provGap,
		)
		badgeSuffix := ""
		if len(badges) > 0 {
			badgeSuffix = " " + strings.Join(badges, " ")
		}
		if narrow {
			availName := effectiveWidth - visibleWidth(prefix) - visibleWidth(badgeSuffix)
			if availName >= 8 && visibleWidth(name) > availName {
				if cleanAlias != "" && visibleWidth(cleanAlias) <= availName {
					name = cleanAlias
				} else {
					name = truncateDisplayWidth(name, availName)
				}
			}
		}
		row := fmt.Sprintf("%s%s%s%s%s", prefix, nameStyle, name, p.reset, badgeSuffix)
		blk := make([]string, 0, 5)
		blk = append(blk, row)
		qPal := paletteForSlot(s, p)
		blk = append(blk, RenderQuotaLinesForWidth(s.Record.Provider, s.Quota, qPal, now, "     ", effectiveWidth)...)
		blocks[i] = blk
	}

	return renderWindowedBlocks(
		blocks,
		cursor,
		curRow,
		rawBudget,
		hasTermHeight,
		effectiveWidth,
		true,
		3,
		func(i int, sel bool) []string {
			return []string{buildCompactAccountRow(i, visible[i], sel, p, now, effectiveWidth)}
		},
		p,
		layout,
	)
}
