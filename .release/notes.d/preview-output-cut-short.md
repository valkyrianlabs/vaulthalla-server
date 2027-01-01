## Previews

Fixed: a converted preview (a 3D model, a video poster or playback copy, a camera RAW photo) could occasionally lose the
last part of its data on a busy server and still be stored as finished. Vaulthalla now reads a converter's output to the
end before it keeps the result. A preview that was stored incomplete before this update is made again when its file
changes, or once it has gone unused long enough to leave the preview cache (`caching.thumbnails.expiry_days`, 30 days by
default).
