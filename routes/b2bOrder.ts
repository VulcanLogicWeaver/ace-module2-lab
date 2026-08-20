/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function normalizeString (str: string): string {
  let normalized = str
  // 1. Decode Unicode escape sequences: \uXXXX and \u{XXXX}
  normalized = normalized.replace(/\\u([0-9a-fA-F]{4})/g, (_, hex) => {
    return String.fromCharCode(parseInt(hex, 16))
  })
  normalized = normalized.replace(/\\u\{([0-9a-fA-F]+)\}/g, (_, hex) => {
    return String.fromCodePoint(parseInt(hex, 16))
  })
  // 2. Decode Hex escape sequences: \xXX
  normalized = normalized.replace(/\\x([0-9a-fA-F]{2})/g, (_, hex) => {
    return String.fromCharCode(parseInt(hex, 16))
  })
  // 3. Decode Octal escape sequences: \OOO (up to 3 octal digits)
  normalized = normalized.replace(/\\([0-7]{1,3})/g, (_, octal) => {
    return String.fromCharCode(parseInt(octal, 8))
  })
  // 4. Decode standard control character escapes: \n, \r, \t, etc.
  const escapes: Record<string, string> = {
    n: '\n',
    r: '\r',
    t: '\t',
    b: '\b',
    f: '\f',
    v: '\v',
    0: '\0'
  }
  normalized = normalized.replace(/\\([nrtbfv0])/g, (_, char) => escapes[char])
  // 5. Remove any other backslash escapes (e.g. \o becomes o)
  normalized = normalized.replace(/\\(.)/g, '$1')
  return normalized
}

function isSafeInput (input: string): boolean {
  // If it's valid JSON, it's 100% safe
  try {
    JSON.parse(input)
    return true
  } catch (e) {
    // Not valid JSON, so we perform strict verification
  }

  // Reject square brackets to prevent property accessor bypass (e.g. obj["constructor"])
  if (input.includes('[') || input.includes(']')) {
    return false
  }

  const normalized = normalizeString(input)

  const dangerousWords = /\b(constructor|prototype|__proto__|process|function|global|require|child_process|exec|spawn|reflect|proxy|import|eval|this|object|array|string|number|boolean|arguments|caller|callee|definegetter|definesetter|tosource|valueof|tostring|os|fs|path|module|main|class|getprototypeof|error|promise|symbol|map|set|weakmap|weakset|charcode|codepoint|atob|btoa|unescape|escape|decodeuri|encodeuri|system|shell|safeeval)\b/i

  if (dangerousWords.test(input) || dangerousWords.test(normalized)) {
    return false
  }

  return true
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = typeof body.orderLinesData === 'string' ? body.orderLinesData : JSON.stringify(body.orderLinesData || '')
      try {
        if (!isSafeInput(orderLinesData)) {
          throw new Error('Blocked potential remote code execution/sandbox escape.')
        }
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
