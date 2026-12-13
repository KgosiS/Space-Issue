import { randomBytes, scryptSync } from 'node:crypto'
import { stdin, stdout } from 'node:process'

if (!stdin.isTTY || !stdin.setRawMode) {
  console.error('Run this command in an interactive terminal so the password is not echoed.')
  process.exit(1)
}

stdout.write('Owner password (minimum 12 characters): ')
stdin.setRawMode(true)
stdin.resume()

let password = ''
stdin.on('data', chunk => {
  for (const byte of chunk) {
    if (byte === 3) process.exit(1)
    if (byte === 13 || byte === 10) {
      stdin.setRawMode(false)
      stdin.pause()
      stdout.write('\n')
      if (password.length < 12) {
        console.error('Password must be at least 12 characters.')
        process.exit(1)
      }
      const salt = randomBytes(16).toString('hex')
      const digest = scryptSync(password, salt, 64).toString('hex')
      password = ''
      console.log(`OWNER_PASSWORD_HASH=scrypt$${salt}$${digest}`)
      process.exit(0)
    }
    if (byte === 127 || byte === 8) password = password.slice(0, -1)
    else if (byte >= 32) password += String.fromCharCode(byte)
  }
})
