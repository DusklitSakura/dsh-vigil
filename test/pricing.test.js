/**
 * Official DeepSeek price table, Beijing peak/off-peak resolution and cost
 * estimation (the AI audit no longer needs a manually typed unit price).
 */

import assert from 'node:assert/strict'
import test from 'node:test'

import { resolveConfig } from '../src/config.js'
import {
  OFFICIAL_PRICES,
  estimateCostDetail,
  isPeakAt,
  officialPriceFor,
  resolvePricing,
} from '../src/pricing.js'

/** PRC statutory holidays in 2026, as the online holiday feed returns them. */
const HOLIDAYS_2026 = [
  '2026-01-01', '2026-01-02', '2026-01-03',
  '2026-02-15', '2026-02-16', '2026-02-17', '2026-02-18', '2026-02-19',
  '2026-02-20', '2026-02-21', '2026-02-22', '2026-02-23',
  '2026-04-04', '2026-04-05', '2026-04-06',
  '2026-05-01', '2026-05-02', '2026-05-03', '2026-05-04', '2026-05-05',
  '2026-06-19', '2026-06-20', '2026-06-21',
  '2026-09-25', '2026-09-26', '2026-09-27',
  '2026-10-01', '2026-10-02', '2026-10-03', '2026-10-04', '2026-10-05',
  '2026-10-06', '2026-10-07',
]

/** A Date pinned to an explicit Beijing (+08:00) wall-clock time. */
function bj(value) {
  return new Date(`2026-${value}+08:00`)
}

test('pricing: Beijing peak windows on a normal workday', () => {
  // 2026-05-06 is a Wednesday.
  assert.equal(isPeakAt(bj('05-06T09:00:00')), true, '09:00 is the start of the morning peak')
  assert.equal(isPeakAt(bj('05-06T10:00:00')), true)
  assert.equal(isPeakAt(bj('05-06T11:59:00')), true)
  assert.equal(isPeakAt(bj('05-06T12:00:00')), false, '12:00 starts the lunch off-peak window')
  assert.equal(isPeakAt(bj('05-06T12:30:00')), false)
  assert.equal(isPeakAt(bj('05-06T13:59:00')), false)
  assert.equal(isPeakAt(bj('05-06T14:00:00')), true, '14:00 starts the afternoon peak')
  assert.equal(isPeakAt(bj('05-06T15:00:00')), true)
  assert.equal(isPeakAt(bj('05-06T17:59:00')), true)
  assert.equal(isPeakAt(bj('05-06T18:00:00')), false, '18:00 ends the peak')
  assert.equal(isPeakAt(bj('05-06T23:30:00')), false)
  assert.equal(isPeakAt(bj('05-06T02:00:00')), false)
})

test('pricing: weekends and PRC statutory holidays are off-peak all day', () => {
  const holidays = HOLIDAYS_2026
  assert.equal(isPeakAt(bj('05-09T10:00:00'), holidays), false, 'Saturday')
  assert.equal(isPeakAt(bj('05-10T15:00:00'), holidays), false, 'Sunday')
  assert.equal(isPeakAt(bj('10-01T10:00:00'), holidays), false, 'National Day (2026-10-01 is a Thursday)')
  assert.equal(isPeakAt(bj('10-07T15:00:00'), holidays), false, 'National Day holiday tail')
  assert.equal(isPeakAt(bj('02-16T10:00:00'), holidays), false, 'Spring Festival (2026-02-16 is a Monday)')
  assert.equal(isPeakAt(bj('01-01T10:00:00'), holidays), false, "New Year's Day")
  assert.ok(holidays.includes('2026-02-15'))
  assert.ok(holidays.includes('2026-02-23'))
  assert.ok(holidays.includes('2026-10-01'))
  assert.ok(holidays.includes('2026-10-07'))
  assert.equal(holidays.includes('2026-10-08'), false, 'the holiday list is not open-ended')
  // Without synced holiday data a weekday holiday prices as peak: conservative
  // (the estimate never understates the official cost).
  assert.equal(isPeakAt(bj('10-01T10:00:00')), true, 'no holiday data => weekday peak price')
})

test('pricing: UTC instants map to the Beijing calendar and hour', () => {
  assert.equal(isPeakAt('2026-05-06T01:30:00Z'), true, '01:30Z == 09:30 Beijing')
  assert.equal(isPeakAt('2026-05-06T04:00:00Z'), false, '04:00Z == 12:00 Beijing')
  assert.equal(isPeakAt('2026-05-06T06:00:00Z'), true, '06:00Z == 14:00 Beijing')
  assert.equal(isPeakAt('2026-05-06T10:00:00Z'), false, '10:00Z == 18:00 Beijing')
  assert.equal(isPeakAt('2026-05-05T16:30:00Z'), false, '16:30Z == 00:30 Beijing next day')
  assert.equal(isPeakAt('2026-05-08T02:00:00Z'), true, 'Friday 10:00 Beijing from a Friday UTC instant')
  assert.equal(isPeakAt('2026-05-09T02:00:00Z'), false, 'Saturday 10:00 Beijing')
  assert.equal(isPeakAt('2026-10-01T02:00:00Z', HOLIDAYS_2026), false, 'National Day 10:00 Beijing')
  // Invalid input degrades to off-peak rather than throwing.
  assert.equal(isPeakAt('not-a-date'), false)
  assert.equal(isPeakAt(''), false)
})

test('pricing: models map to the official Flash/Pro family (unknown => default Flash)', () => {
  const peak = '2026-05-06T10:00:00+08:00'
  const offpeak = '2026-05-06T22:00:00+08:00'
  const flashPeak = officialPriceFor('deepseek-v4-flash', peak)
  assert.deepEqual({ input: flashPeak.input, output: flashPeak.output, hit: flashPeak.hit }, { input: 2, output: 8, hit: 0.04 })
  assert.equal(flashPeak.peak, true)
  assert.equal(flashPeak.matched, true)
  assert.equal(flashPeak.currency, 'CNY')
  assert.equal(flashPeak.unit, 'per1M')
  assert.equal(flashPeak.series, 'flash')

  const flashOff = officialPriceFor('deepseek-flash', offpeak)
  assert.deepEqual({ input: flashOff.input, output: flashOff.output, hit: flashOff.hit }, { input: 1, output: 4, hit: 0.02 })
  assert.equal(flashOff.peak, false)

  const vision = officialPriceFor('deepseek-v4-flash-vision-exp', peak)
  assert.equal(vision.series, 'flash')
  assert.equal(vision.input, OFFICIAL_PRICES.flash.input[1])

  const proPeak = officialPriceFor('deepseek-v4-pro', peak)
  assert.deepEqual({ input: proPeak.input, output: proPeak.output, hit: proPeak.hit }, { input: 9, output: 27, hit: 0.3 })
  assert.equal(proPeak.series, 'pro')
  assert.equal(proPeak.matched, true)

  const proOff = officialPriceFor('deepseek-v4-pro', offpeak)
  assert.deepEqual({ input: proOff.input, output: proOff.output, hit: proOff.hit }, { input: 4.5, output: 13.5, hit: 0.15 })

  const unknown = officialPriceFor('some-other-model', peak)
  assert.equal(unknown.matched, false, 'an unknown model is the default Flash fallback')
  assert.equal(unknown.series, 'flash')
  assert.equal(unknown.input, 2)
  assert.equal(unknown.model, 'some-other-model')
})

test('pricing: resolvePricing defaults to official and honours custom mode', () => {
  const peak = '2026-05-06T10:00:00+08:00'
  const official = resolvePricing({ aiAudit: {} }, 'deepseek-v4-flash', peak)
  assert.equal(official.source, 'official')
  assert.equal(official.peak, true)
  assert.equal(official.input, 2)
  assert.equal(official.output, 8)
  assert.equal(official.hit, 0.04)
  assert.equal(official.currency, 'CNY')

  const custom = resolvePricing({
    aiAudit: { pricing: { mode: 'custom' }, prices: { input: 3, output: 12 } },
  }, 'deepseek-v4-pro', peak)
  assert.equal(custom.source, 'custom')
  assert.equal(custom.peak, true)
  assert.equal(custom.input, 3)
  assert.equal(custom.output, 12)
  assert.equal(custom.hit, null)

  const empty = resolvePricing({ aiAudit: { pricing: { mode: 'custom' }, prices: { input: 0, output: 0 } } }, '', peak)
  assert.equal(empty.source, 'custom')
  assert.equal(empty.input, 0)
  assert.match(empty.note, /未填写/)

  // A bogus mode is resolved by config.js before it reaches pricing; a raw
  // object with a bad mode falls back to the official table.
  const bogus = resolvePricing({ aiAudit: { pricing: { mode: 'bogus' } } }, 'deepseek-v4-flash', peak)
  assert.equal(bogus.source, 'official')
})

test('pricing: estimateCostDetail charges miss input + output with a 6-decimal cost', () => {
  const peakPricing = resolvePricing({ aiAudit: {} }, 'deepseek-v4-flash', '2026-05-06T10:00:00+08:00')
  const peak = estimateCostDetail({ input: 1_000_000, output: 1_000_000 }, peakPricing)
  assert.equal(peak.cost, 10, '2 CNY input + 8 CNY output at peak')
  assert.equal(peak.inputCost, 2)
  assert.equal(peak.outputCost, 8)
  assert.equal(peak.source, 'official')
  assert.equal(peak.peak, true)
  assert.match(peak.note, /未命中/)

  const offpeakPricing = resolvePricing({ aiAudit: {} }, 'deepseek-v4-flash', '2026-05-06T22:00:00+08:00')
  assert.equal(estimateCostDetail({ input: 1_000_000, output: 1_000_000 }, offpeakPricing).cost, 5)

  const custom = estimateCostDetail(
    { input: 1000, output: 500 },
    resolvePricing({ aiAudit: { pricing: { mode: 'custom' }, prices: { input: 2, output: 8 } } }, '', new Date()),
  )
  assert.equal(custom.cost, 0.006)
  assert.equal(custom.inputCost, 0.002)
  assert.equal(custom.outputCost, 0.004)

  const unpriced = estimateCostDetail(
    { input: 1000, output: 500 },
    resolvePricing({ aiAudit: { pricing: { mode: 'custom' }, prices: { input: 0, output: 0 } } }, '', new Date()),
  )
  assert.equal(unpriced.cost, null, 'an empty custom price must not fake a zero cost')

  // Sub-fen tokens are kept (six decimals), not rounded to zero at four.
  const tiny = estimateCostDetail({ input: 3, output: 2 }, resolvePricing({ aiAudit: {} }, 'some-unknown-model', '2026-05-06T22:00:00+08:00'))
  assert.equal(tiny.cost, 0.000011, '3 tokens at 1 CNY/1M + 2 tokens at 4 CNY/1M')
})

test('pricing: config validates the mode and defaults to official', () => {
  const defaults = resolveConfig({})
  assert.equal(defaults.config.aiAudit.pricing.mode, 'official')
  assert.deepEqual(defaults.config.aiAudit.prices, { input: 0, output: 0 })

  const custom = resolveConfig({ aiAudit: { pricing: { mode: 'custom' } } })
  assert.equal(custom.config.aiAudit.pricing.mode, 'custom')
  assert.equal(custom.warnings.some(warning => warning.includes('aiAudit.pricing')), false)

  const bogus = resolveConfig({ aiAudit: { pricing: { mode: 'free' } } })
  assert.equal(bogus.config.aiAudit.pricing.mode, 'official')
  assert.ok(bogus.warnings.some(warning => warning.includes('aiAudit.pricing.mode')))
})
