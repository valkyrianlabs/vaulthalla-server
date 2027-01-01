import React from 'react'

// Where the charts of a vault stand, also while they load: as high as they are.
export const CHART_HEIGHT = 168
export const CHART_GRID = 'grid gap-x-8 gap-y-6 sm:grid-cols-2 xl:grid-cols-3'

export const ChartPlaces = ({ charts = 6, range = true }: { charts?: number; range?: boolean }) => (
  <div aria-hidden>
    {range ? <div className="skeleton mb-5 h-8 w-44" /> : null}
    <div className={CHART_GRID}>
      {Array.from({ length: charts }, (_, i) => (
        <div key={i}>
          <div className="skeleton mb-2 h-5 w-32" />
          <div className="skeleton rounded-control" style={{ height: CHART_HEIGHT }} />
        </div>
      ))}
    </div>
  </div>
)
