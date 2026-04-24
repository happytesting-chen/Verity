import clsx from 'clsx'

const styles = {
  base: [
    'before:content-[""] before:absolute before:top-0 before:left-0 before:right-0 before:h-0.5',
    'bg-surface2 border border-border rounded-lg text-center py-3.5 px-2 relative overflow-hidden',
  ],
  text: {
    accent: ['text-accent'],
    red: ['text-red'],
    orange: ['text-orange'],
    green: ['text-green'],
    yellow: ['text-yellow'],
    muted: ['text-muted'],
  },
  stripe: {
    accent: ['before:bg-accent'],
    red: ['before:bg-red'],
    orange: ['before:bg-orange'],
    green: ['before:bg-green'],
    yellow: ['before:bg-yellow'],
    muted: ['before:bg-muted'],
  },
}

type ScoreCardProps = {
  score: number | string
  label: string
  color?: keyof typeof styles.text
  stripe?: boolean
  className?: string
} & React.ComponentPropsWithoutRef<'div'>

export const ScoreCard = ({
  score,
  label,
  color,
  stripe = true,
  className,
  ...props
}: ScoreCardProps) => {
  return (
    <div
      {...props}
      className={clsx(className, styles.base, styles.stripe[color ?? 'accent'])}
    >
      <div
        className={clsx(
          'text-[2.1em] leading-none font-bold',
          stripe && styles.text[color ?? 'accent']
        )}
      >
        {score}
      </div>
      <div className="text-muted mt-1 font-mono text-[0.68em] tracking-wide">
        {label}
      </div>
    </div>
  )
}
