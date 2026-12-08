import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import { createRequire } from 'node:module'
import os from 'node:os'
import path from 'node:path'

const require = createRequire(import.meta.url)
const tscBin = require.resolve('typescript/bin/tsc')
const testsDir = path.resolve(import.meta.dirname)
const testSources = fs
  .readdirSync(testsDir)
  .filter((name) => name.endsWith('.test.ts'))
  .sort()
  .map((name) => path.join(testsDir, name))

if (testSources.length === 0) {
  console.error('No *.test.ts files found under frontend/tests.')
  process.exit(1)
}

const outDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-fe-tests-'))

try {
  execFileSync(
    process.execPath,
    [
      tscBin,
      '--ignoreConfig',
      '--ignoreDeprecations',
      '6.0',
      '--target',
      'es2022',
      '--module',
      'commonjs',
      '--moduleResolution',
      'node',
      '--strict',
      '--skipLibCheck',
      '--esModuleInterop',
      '--types',
      'node',
      '--outDir',
      outDir,
      ...testSources,
    ],
    { stdio: 'inherit' },
  )

  const compiledTestsDir = path.join(outDir, 'tests')
  const compiledFiles = fs
    .readdirSync(compiledTestsDir)
    .filter((name) => name.endsWith('.test.js'))
    .sort()
    .map((name) => path.join(compiledTestsDir, name))

  execFileSync(process.execPath, ['--test', ...compiledFiles], {
    stdio: 'inherit',
  })
} finally {
  fs.rmSync(outDir, { recursive: true, force: true })
}
