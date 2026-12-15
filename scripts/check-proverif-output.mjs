#!/usr/bin/env node
/**
 * Verifies ProVerif 2.05 execution output for `docs/formal/cocoon_v4.pv`:
 *   1. ZERO `cannot be proved` results anywhere in the output.
 *   2. All 12 security queries MUST report `is true.`
 *   3. All 9 reachability sanity checks (`SanityReached*`) MUST report `is false.` (non-vacuous!)
 *   4. If a committed reference output path is passed as argv[3], ensures its `RESULT` summary
 *      matches the live execution so stale verification output cannot drift silently in CI.
 */
import { readFileSync } from 'node:fs';

const livePath = process.argv[2];
const committedPath = process.argv[3];

if (!livePath) {
  console.error('Usage: node scripts/check-proverif-output.mjs <live-output.txt> [committed-output.txt]');
  process.exit(2);
}

const extractResults = (text) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.startsWith('RESULT '));

const liveText = readFileSync(livePath, 'utf8');
const liveResults = extractResults(liveText);

const REQUIRED_TRUE = [
  'RESULT not attacker_p1(msg_epoch2_fs[]) is true.',
  'RESULT not attacker_p1(msg_pcs_recovered[]) is true.',
  'RESULT not attacker_p1(room_name_secret[]) is true.',
  'RESULT not attacker_p1(msg_after_eve_removal[]) is true.',
  'RESULT not attacker_p1(epoch3_roster_secret[]) is true.',
  'RESULT not attacker_p1(drop_file_for_bob[]) is true.',
  'RESULT inj-event(JoinerAcceptedV41(hpk,jpk,rid,inv,th)) ==> inj-event(HostAdmittedV41(hpk,jpk,rid,inv,th)) is true.',
  'RESULT event(RecvAuthMsg(spk,th,m)) ==> event(SenderSentMsg(spk,th,m)) is true.',
  'RESULT event(PeerConfirmedEpochV41(spk,rid,th,rh)) ==> event(SenderEmittedConfirmV41(spk,rid,th,rh)) is true.',
  'RESULT event(MemberAcceptedTerminate(hpk,rid,pth)) ==> event(HostIssuedTerminate(hpk,rid,pth)) is true.',
  'RESULT inj-event(ClientVerifiedAttestV41(rpk_1,cnonce,cid,inst)) ==> inj-event(RelaySignedAttestV41(rpk_1,cnonce,cid,inst)) is true.',
  'RESULT not event(DowngradeAccepted) is true.',
];

const REQUIRED_REACHABLE_FALSE = [
  'RESULT not event(SanityReachedWelcomeV41) is false.',
  'RESULT not event(SanityReachedLeakedInviteWelcome) is false.',
  'RESULT not event(SanityReachedAuthMsg) is false.',
  'RESULT not event(SanityReachedPcsRecovered) is false.',
  'RESULT not event(SanityReachedDropChunk) is false.',
  'RESULT not event(SanityReachedPostRemoval) is false.',
  'RESULT not event(SanityReachedEpochConfirmV41) is false.',
  'RESULT not event(SanityReachedTerminate) is false.',
  'RESULT not event(SanityReachedRelayAttestV41) is false.',
];

let failed = false;

const unproved = liveResults.filter((r) => r.includes('cannot be proved'));
if (unproved.length > 0) {
  console.error('FAIL (unproved queries): ProVerif reported cannot be proved:', unproved);
  failed = true;
}

for (const expected of REQUIRED_TRUE) {
  if (!liveResults.includes(expected)) {
    console.error(`FAIL (security query): missing "${expected}"`);
    failed = true;
  }
}

for (const expected of REQUIRED_REACHABLE_FALSE) {
  if (!liveResults.includes(expected)) {
    console.error(`FAIL (reachability sanity check): missing "${expected}"`);
    failed = true;
  }
}

const totalExpected = REQUIRED_TRUE.length + REQUIRED_REACHABLE_FALSE.length;
if (liveResults.length !== totalExpected) {
  console.error(`FAIL (query count mismatch): expected ${totalExpected} RESULT lines, found ${liveResults.length}`);
  failed = true;
}

if (committedPath) {
  const committedResults = extractResults(readFileSync(committedPath, 'utf8'));
  if (JSON.stringify(liveResults) !== JSON.stringify(committedResults)) {
    console.error('FAIL (stale output): committed docs/formal/proverif-output.txt RESULT lines do not match live ProVerif execution.');
    console.error('Live     :', liveResults);
    console.error('Committed:', committedResults);
    failed = true;
  }
}

if (failed) {
  process.exit(1);
}

console.log(
  `PASS: ProVerif 2.05 verified ${REQUIRED_TRUE.length}/${REQUIRED_TRUE.length} security queries TRUE and ${REQUIRED_REACHABLE_FALSE.length}/${REQUIRED_REACHABLE_FALSE.length} reachability sanity checks REACHABLE (0 cannot be proved).`,
);
