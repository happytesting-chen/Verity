import clsx from 'clsx'

const styles = {
  base: ['font-sans'],
  colorful: [
    'from-accent to-accent2 mt-2 w-full cursor-pointer rounded-md border-0 bg-linear-to-br py-2.75 text-base font-bold tracking-wide text-white uppercase shadow-[0_0_20px_rgba(0,212,255,.2)] transition-all hover:-translate-y-px hover:shadow-[0_0_30px_rgba(0,212,255,.4)]',
    'disabled:transform-none disabled:cursor-not-allowed disabled:opacity-40',
  ],
  outline: [
    'bg-surface2 text-text border-border2 hover:border-accent hover:text-accent w-full cursor-pointer mt-2 w-full rounded-md border py-2.75 text-base font-bold tracking-wide uppercase transition-all',
  ],
  plain: [],
}

type ButtonProps = (
  | { colorful: true; outline?: never; plain?: never }
  | { colorful?: never; outline: true; plain?: never }
  | { colorful?: never; outline?: never; plain: true }
  | { colorful?: never; outline?: never; plain?: never }
) & {
  className?: string
  children: React.ReactNode
} & React.ComponentPropsWithoutRef<'button'>

export const Button = ({
  colorful,
  outline,
  plain,
  className,
  children,
  ...props
}: ButtonProps) => {
  return (
    <button
      {...props}
      className={clsx(
        className,
        styles.base,
        colorful
          ? styles.colorful
          : outline
            ? styles.outline
            : plain
              ? styles.plain
              : ''
      )}
    >
      {children}
    </button>
  )
}

export function TouchTarget({ children }: { children: React.ReactNode }) {
  return (
    <>
      <span
        className="absolute top-1/2 left-1/2 size-[max(100%,2.75rem)] -translate-x-1/2 -translate-y-1/2 pointer-fine:hidden"
        aria-hidden="true"
      />
      {children}
    </>
  )
}
