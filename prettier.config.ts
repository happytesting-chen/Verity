import type { Config } from "prettier"

const config: Config = {
  printWidth: 88,
  semi: false,
  singleQuote: true,
  tabWidth: 2,
  trailingComma: 'es5',
  plugins: ['prettier-plugin-tailwindcss'],
}

export default config