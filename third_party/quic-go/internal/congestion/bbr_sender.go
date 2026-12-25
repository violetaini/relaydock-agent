package congestion

import (
	"math"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/utils"
	"github.com/quic-go/quic-go/qlogwriter"
)

// NewDefaultSender returns Chitanda's default QUIC congestion controller (BBR),
// with CHITANDA_QUIC_CC=cubic allowing explicit fallback to Cubic.
func NewDefaultSender(
	clock Clock,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	initialMaxDatagramSize protocol.ByteCount,
	reno bool,
	qlogger qlogwriter.Recorder,
) SendAlgorithmWithDebugInfos {
	return NewSenderForCC("", clock, rttStats, connStats, initialMaxDatagramSize, reno, qlogger)
}

// NewSenderForCC selects a per-connection congestion controller ("bbr" or
// "cubic"). When cc is empty, it falls back to CHITANDA_QUIC_CC and defaults
// to BBR.
func NewSenderForCC(
	cc string,
	clock Clock,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	initialMaxDatagramSize protocol.ByteCount,
	reno bool,
	qlogger qlogwriter.Recorder,
) SendAlgorithmWithDebugInfos {
	mode := strings.ToLower(strings.TrimSpace(cc))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(os.Getenv("CHITANDA_QUIC_CC")))
	}
	if mode == "cubic" {
		return NewCubicSender(clock, rttStats, connStats, initialMaxDatagramSize, reno, qlogger)
	}
	return NewBBRSender(clock, rttStats, connStats, initialMaxDatagramSize, qlogger)
}

type bbrMode int

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

const (
	bbrHighGain         = 2.8853900817779268
	bbrDrainGain        = 1.0 / bbrHighGain
	bbrProbeBWGain      = 2.0
	bbrProbeRTTPackets  = 4
	bbrBwWindowRounds   = 10
	bbrMinRTTWindow     = 10 * time.Second
	bbrProbeRTTDuration = 200 * time.Millisecond
	bbrFullBwThresh     = 1.25
	bbrFullBwRounds     = 3
	bbrLossThreshV2     = 0.20
	bbrLossBeta         = 0.85
	bbrMinBwBytesPerSec = 128 * 1024
)

var bbrCycleGains = [8]float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

type bbrBwSample struct {
	val   float64
	round uint64
}

type bbrMaxFilter struct {
	window uint64
	best   [3]bbrBwSample
}

func (f *bbrMaxFilter) reset(val float64, round uint64) {
	s := bbrBwSample{val: val, round: round}
	f.best = [3]bbrBwSample{s, s, s}
}

func (f *bbrMaxFilter) get() float64 { return f.best[0].val }

func (f *bbrMaxFilter) update(val float64, round uint64) float64 {
	if val >= f.best[0].val || round-f.best[2].round > f.window {
		f.reset(val, round)
		return f.best[0].val
	}
	if val >= f.best[1].val {
		f.best[1] = bbrBwSample{val: val, round: round}
		f.best[2] = f.best[1]
	} else if val >= f.best[2].val {
		f.best[2] = bbrBwSample{val: val, round: round}
	}
	dt := round - f.best[0].round
	if dt > f.window {
		f.best[0] = f.best[1]
		f.best[1] = f.best[2]
		f.best[2] = bbrBwSample{val: val, round: round}
		if round-f.best[0].round > f.window {
			f.best[0] = f.best[1]
			f.best[1] = f.best[2]
		}
	} else if f.best[1].round == f.best[0].round && dt > f.window/4 {
		f.best[2] = bbrBwSample{val: val, round: round}
		f.best[1] = f.best[2]
	} else if f.best[2].round == f.best[1].round && dt > f.window/2 {
		f.best[2] = bbrBwSample{val: val, round: round}
	}
	return f.best[0].val
}

type bbrSentInfo struct {
	sentTime      monotime.Time
	firstSentTime monotime.Time
	delivered     uint64
	deliveredTime monotime.Time
	appLimited    bool
}

type bbrSender struct {
	clock     Clock
	rttStats  *utils.RTTStats
	connStats *utils.ConnectionStats
	pacer     *pacer

	mode            bbrMode
	maxDatagramSize protocol.ByteCount
	cwnd            protocol.ByteCount
	minCwnd         protocol.ByteCount
	maxCwnd         protocol.ByteCount
	pacingGain      float64
	cwndGain        float64

	delivered       uint64
	deliveredTime   monotime.Time
	firstSentTime   monotime.Time
	lastSentPkt     protocol.PacketNumber
	lastAckedPkt    protocol.PacketNumber
	appLimitedUntil uint64
	sentHistory     map[protocol.PacketNumber]bbrSentInfo

	roundCount        uint64
	nextRoundDeliver  uint64
	bwFilter          bbrMaxFilter
	minRTT            time.Duration
	minRTTStamp       monotime.Time
	probeRTTDoneStamp monotime.Time
	probeRTTRoundDone bool

	fullBwReached bool
	fullBw        float64
	fullBwCount   int

	cycleIdx   int
	cycleStamp monotime.Time

	inRecovery      bool
	recoveryEndPkt  protocol.PacketNumber
	roundAckedBytes uint64
	roundLostBytes  uint64
	inflightHi      protocol.ByteCount
}

var (
	_ SendAlgorithm               = &bbrSender{}
	_ SendAlgorithmWithDebugInfos = &bbrSender{}
)

// NewBBRSender creates a loss-insensitive BBR congestion controller for quic-go.
func NewBBRSender(
	clock Clock,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	maxDatagramSize protocol.ByteCount,
	_ qlogwriter.Recorder,
) *bbrSender {
	if maxDatagramSize < initialMaxDatagramSize {
		maxDatagramSize = initialMaxDatagramSize
	}
	b := &bbrSender{
		clock:           clock,
		rttStats:        rttStats,
		connStats:       connStats,
		mode:            bbrStartup,
		maxDatagramSize: maxDatagramSize,
		cwnd:            32 * maxDatagramSize,
		minCwnd:         bbrProbeRTTPackets * maxDatagramSize,
		maxCwnd:         protocol.MaxCongestionWindowPackets * maxDatagramSize,
		pacingGain:      bbrHighGain,
		cwndGain:        bbrHighGain,
		bwFilter:        bbrMaxFilter{window: bbrBwWindowRounds},
		sentHistory:     make(map[protocol.PacketNumber]bbrSentInfo, 256),
	}
	b.pacer = newPacer(b.bandwidthEstimate)
	b.pacer.SetMaxDatagramSize(maxDatagramSize)
	return b
}

func (b *bbrSender) bandwidthEstimate() Bandwidth {
	bw := b.bwFilter.get()
	if bw <= 0 {
		rtt := b.rttStats.SmoothedRTT()
		if rtt <= 0 {
			rtt = 100 * time.Millisecond
		}
		bw = float64(b.cwnd) / rtt.Seconds()
	}
	rate := bw * b.pacingGain
	if rate < bbrMinBwBytesPerSec {
		rate = bbrMinBwBytesPerSec
	}
	// pacer multiplies bandwidthEstimate by 5/4; scale by 4/5 so exact pacingGain is applied.
	return Bandwidth(rate*0.8) * BytesPerSecond
}

func (b *bbrSender) TimeUntilSend(bytesInFlight protocol.ByteCount) monotime.Time {
	return b.pacer.TimeUntilSend()
}

func (b *bbrSender) HasPacingBudget(now monotime.Time) bool {
	return b.pacer.Budget(now) >= b.maxDatagramSize
}

func (b *bbrSender) CanSend(bytesInFlight protocol.ByteCount) bool {
	return bytesInFlight < b.cwnd
}

func (b *bbrSender) MaybeExitSlowStart() {}

func (b *bbrSender) InSlowStart() bool { return b.mode == bbrStartup }

func (b *bbrSender) InRecovery() bool { return b.inRecovery }

func (b *bbrSender) GetCongestionWindow() protocol.ByteCount { return b.cwnd }

func (b *bbrSender) SetMaxDatagramSize(s protocol.ByteCount) {
	if s < b.maxDatagramSize {
		return
	}
	b.maxDatagramSize = s
	b.minCwnd = bbrProbeRTTPackets * s
	if b.cwnd < b.minCwnd {
		b.cwnd = b.minCwnd
	}
	b.pacer.SetMaxDatagramSize(s)
}

func (b *bbrSender) OnPacketSent(
	sentTime monotime.Time,
	bytesInFlight protocol.ByteCount,
	packetNumber protocol.PacketNumber,
	bytes protocol.ByteCount,
	isRetransmittable bool,
) {
	b.pacer.SentPacket(sentTime, bytes)
	if !isRetransmittable {
		return
	}
	if bytesInFlight == 0 {
		b.firstSentTime = sentTime
		b.deliveredTime = sentTime
	}
	if packetNumber > b.lastSentPkt {
		b.lastSentPkt = packetNumber
	}
	if bytesInFlight+bytes < b.cwnd {
		b.appLimitedUntil = b.delivered + uint64(bytesInFlight+bytes)
	}
	if len(b.sentHistory) >= 8192 {
		for pn := range b.sentHistory {
			if pn <= b.lastAckedPkt {
				delete(b.sentHistory, pn)
			}
		}
		if len(b.sentHistory) >= 8192 {
			clear(b.sentHistory)
		}
	}
	b.sentHistory[packetNumber] = bbrSentInfo{
		sentTime:      sentTime,
		firstSentTime: b.firstSentTime,
		delivered:     b.delivered,
		deliveredTime: b.deliveredTime,
		appLimited:    b.appLimitedUntil > b.delivered,
	}
}

func (b *bbrSender) OnPacketAcked(
	packetNumber protocol.PacketNumber,
	ackedBytes protocol.ByteCount,
	priorInFlight protocol.ByteCount,
	eventTime monotime.Time,
) {
	if packetNumber > b.lastAckedPkt {
		b.lastAckedPkt = packetNumber
	}
	b.delivered += uint64(ackedBytes)
	b.roundAckedBytes += uint64(ackedBytes)

	if b.inRecovery && packetNumber > b.recoveryEndPkt {
		b.inRecovery = false
	}

	info, ok := b.sentHistory[packetNumber]
	if ok {
		delete(b.sentHistory, packetNumber)
	}

	roundStart := false
	if ok && info.delivered >= b.nextRoundDeliver {
		b.nextRoundDeliver = b.delivered
		b.roundCount++
		roundStart = true
		b.onRoundEnd()
	}

	if ok {
		deliveredDelta := b.delivered - info.delivered
		sendElapsed := info.sentTime.Sub(info.firstSentTime)
		ackElapsed := eventTime.Sub(info.deliveredTime)
		interval := max(sendElapsed, ackElapsed)
		if interval > 0 && deliveredDelta > 0 {
			rate := float64(deliveredDelta) / interval.Seconds()
			if !info.appLimited || rate >= b.bwFilter.get() {
				b.bwFilter.update(rate, b.roundCount)
			}
		}
	}
	b.deliveredTime = eventTime
	if ok {
		b.firstSentTime = info.sentTime
	}

	rtt := b.rttStats.LatestRTT()
	if rtt <= 0 && ok {
		rtt = eventTime.Sub(info.sentTime)
	}
	if rtt > 0 {
		b.updateMinRTT(eventTime, rtt, priorInFlight)
	}

	if !b.fullBwReached && roundStart {
		bw := b.bwFilter.get()
		if bw >= b.fullBw*bbrFullBwThresh {
			b.fullBw = bw
			b.fullBwCount = 0
		} else {
			b.fullBwCount++
			if b.fullBwCount >= bbrFullBwRounds {
				b.fullBwReached = true
			}
		}
	}

	if b.mode == bbrStartup && b.fullBwReached {
		b.mode = bbrDrain
		b.pacingGain = bbrDrainGain
		b.cwndGain = bbrHighGain
	}
	if b.mode == bbrDrain && priorInFlight <= b.bdp(1.0) {
		b.enterProbeBW(eventTime)
	}
	if b.mode == bbrProbeBW {
		b.updateCyclePhase(eventTime, priorInFlight, roundStart)
	}
	if b.mode == bbrProbeRTT {
		b.updateProbeRTT(eventTime, priorInFlight, roundStart)
	}
	b.updateCwnd(ackedBytes)
}

func (b *bbrSender) onRoundEnd() {
	total := b.roundAckedBytes + b.roundLostBytes
	if total >= uint64(8*b.maxDatagramSize) {
		lossRate := float64(b.roundLostBytes) / float64(total)
		if lossRate >= bbrLossThreshV2 {
			capTarget := protocol.ByteCount(float64(b.cwnd) * bbrLossBeta)
			if capTarget < b.minCwnd {
				capTarget = b.minCwnd
			}
			if b.inflightHi == 0 || capTarget < b.inflightHi {
				b.inflightHi = capTarget
			}
		} else if lossRate < 0.05 && b.inflightHi > 0 {
			b.inflightHi = protocol.ByteCount(float64(b.inflightHi) * 1.15)
			if b.inflightHi > b.bdp(bbrProbeBWGain)*2 {
				b.inflightHi = 0
			}
		}
	}
	b.roundAckedBytes = 0
	b.roundLostBytes = 0
}

func (b *bbrSender) updateMinRTT(now monotime.Time, rtt time.Duration, priorInFlight protocol.ByteCount) {
	if b.minRTT == 0 || rtt <= b.minRTT {
		b.minRTT = rtt
		b.minRTTStamp = now
		return
	}
	if now.Sub(b.minRTTStamp) > bbrMinRTTWindow {
		if b.mode != bbrProbeRTT && priorInFlight > b.minCwnd {
			b.mode = bbrProbeRTT
			b.pacingGain = 1.0
			b.cwndGain = 1.0
			b.probeRTTDoneStamp = 0
			b.probeRTTRoundDone = false
		}
		b.minRTT = rtt
		b.minRTTStamp = now
	}
}

func (b *bbrSender) enterProbeBW(now monotime.Time) {
	b.mode = bbrProbeBW
	b.cwndGain = bbrProbeBWGain
	b.cycleIdx = 0
	b.pacingGain = bbrCycleGains[0]
	b.cycleStamp = now
}

func (b *bbrSender) updateCyclePhase(now monotime.Time, priorInFlight protocol.ByteCount, roundStart bool) {
	rtt := b.minRTT
	if rtt <= 0 {
		rtt = 100 * time.Millisecond
	}
	if !b.cycleStamp.IsZero() && now.Sub(b.cycleStamp) < rtt {
		return
	}
	if b.pacingGain < 1.0 && priorInFlight <= b.bdp(1.0) {
		b.cycleIdx = (b.cycleIdx + 1) % len(bbrCycleGains)
		b.pacingGain = bbrCycleGains[b.cycleIdx]
		b.cycleStamp = now
		return
	}
	if roundStart || b.cycleStamp.IsZero() || now.Sub(b.cycleStamp) >= rtt {
		b.cycleIdx = (b.cycleIdx + 1) % len(bbrCycleGains)
		b.pacingGain = bbrCycleGains[b.cycleIdx]
		b.cycleStamp = now
	}
}

func (b *bbrSender) updateProbeRTT(now monotime.Time, priorInFlight protocol.ByteCount, roundStart bool) {
	if b.probeRTTDoneStamp.IsZero() {
		if priorInFlight <= b.minCwnd {
			b.probeRTTDoneStamp = now.Add(bbrProbeRTTDuration)
			b.probeRTTRoundDone = false
		}
		return
	}
	if roundStart {
		b.probeRTTRoundDone = true
	}
	if b.probeRTTRoundDone && !now.Before(b.probeRTTDoneStamp) {
		b.minRTTStamp = now
		if b.fullBwReached {
			b.enterProbeBW(now)
		} else {
			b.mode = bbrStartup
			b.pacingGain = bbrHighGain
			b.cwndGain = bbrHighGain
		}
	}
}

func (b *bbrSender) bdp(gain float64) protocol.ByteCount {
	bw := b.bwFilter.get()
	if bw <= 0 || b.minRTT <= 0 {
		return b.cwnd
	}
	val := math.Ceil(bw * b.minRTT.Seconds() * gain)
	if val < float64(b.minCwnd) {
		return b.minCwnd
	}
	if val > float64(b.maxCwnd) {
		return b.maxCwnd
	}
	return protocol.ByteCount(val)
}

func (b *bbrSender) updateCwnd(ackedBytes protocol.ByteCount) {
	if b.mode == bbrProbeRTT {
		b.cwnd = b.minCwnd
		return
	}
	target := b.bdp(b.cwndGain) + 3*b.maxDatagramSize
	if b.inflightHi > 0 && target > b.inflightHi {
		target = b.inflightHi
	}
	if target < b.minCwnd {
		target = b.minCwnd
	}
	if target > b.maxCwnd {
		target = b.maxCwnd
	}
	if b.fullBwReached {
		b.cwnd = min(b.cwnd+ackedBytes, target)
	} else if b.cwnd < target || b.delivered < uint64(32*b.maxDatagramSize) {
		b.cwnd += ackedBytes
	}
	if b.cwnd < b.minCwnd {
		b.cwnd = b.minCwnd
	}
	if b.cwnd > b.maxCwnd {
		b.cwnd = b.maxCwnd
	}
}

func (b *bbrSender) OnCongestionEvent(number protocol.PacketNumber, lostBytes, priorInFlight protocol.ByteCount) {
	delete(b.sentHistory, number)
	b.roundLostBytes += uint64(lostBytes)
	if !b.inRecovery {
		b.inRecovery = true
		b.recoveryEndPkt = b.lastSentPkt
	}
	floor := max(b.minCwnd, b.bdp(1.0))
	if priorInFlight > lostBytes {
		conserved := priorInFlight - lostBytes + b.maxDatagramSize
		if conserved > floor {
			floor = conserved
		}
	}
	if b.inflightHi > 0 && floor > b.inflightHi {
		floor = b.inflightHi
	}
	if b.cwnd < floor {
		b.cwnd = floor
	}
}

func (b *bbrSender) OnRetransmissionTimeout(packetsRetransmitted bool) {
	if !packetsRetransmitted {
		return
	}
	b.inRecovery = false
	target := max(b.minCwnd, b.bdp(0.5))
	if b.cwnd > target {
		b.cwnd = target
	}
}
