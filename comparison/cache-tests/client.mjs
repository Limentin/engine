// Runs the public tests for HTTP caches (https://github.com/http-tests/cache-tests) and sums up
// what they found, next to the results of other caches that come with them.
//
// Usage: node client.mjs <folder of cache-tests> <address of the cache> [part of a test's name]
//
// Their own client stops without a word when one test never ends. This one gives each 25 seconds.
import fs from 'node:fs'
import path from 'node:path'

const [folder, address, only] = process.argv.slice(2)
const load = file => import(path.resolve(folder, file))
const config = await load('test-engine/client/config.mjs')
const { makeTest, testResults } = await load('test-engine/client/test.mjs')
const { determineTestResult, parseResults, resultTypes } = await load('test-engine/lib/results.mjs')
const suites = (await load('tests/index.mjs')).default

config.setBaseUrl(address)
config.setUseBrowserCache(false)
const tests = suites.flatMap(suite => suite.tests)
  .filter(test => !test.browser_only && (!only || test.id.includes(only)))

// Node ends when nothing is left to wait for, also in the middle of a test.
const awake = setInterval(() => {}, 1000)
const late = () => new Promise(resolve => setTimeout(resolve, 25000))
for (let from = 0; from < tests.length; from += 60) {
  await Promise.all(tests.slice(from, from + 60).map(async test => {
    await Promise.race([makeTest(test), late()])
    testResults[test.id] ??= ['AbortError', 'it never ended']
  }))
}
clearInterval(awake)

const nameOf = type => Object.keys(resultTypes).find(name => resultTypes[name] === type)
const sum = results => {
  const counts = {}
  for (const { id } of tests) {
    const name = nameOf(determineTestResult(suites, id, results))
    counts[name] = (counts[name] ?? 0) + 1
  }
  return counts
}
const all = { this: testResults }
for (const file of fs.readdirSync(path.join(folder, 'results')).filter(file => file.endsWith('.json'))) {
  all[file.slice(0, -5)] = parseResults(JSON.parse(fs.readFileSync(path.join(folder, 'results', file)))).results
}
for (const [name, results] of Object.entries(all)) console.log(name.padEnd(16), JSON.stringify(sum(results)))
for (const test of tests) {
  const result = nameOf(determineTestResult(suites, test.id, testResults))
  if (!['pass', 'yes', 'no'].includes(result)) {
    console.log(`${result} ${test.id}: ${test.name} ${JSON.stringify(testResults[test.id])}`)
  }
}
const failed = tests.some(test => determineTestResult(suites, test.id, testResults) === resultTypes.fail)
process.exit(failed ? 1 : 0)
