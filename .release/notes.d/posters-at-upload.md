## Previews

- **Video posters are made when a video is uploaded.** A video's poster thumbnail used to be made only the first time something asked for it, so a freshly uploaded video showed a blank tile until it was viewed. Uploads now queue thumbnails for every file the server can make one for (photos, PDFs, camera RAWs named by extension, videos), on every upload path: the web console, the device lane Vaulthalla Desktop and Finder use, the S3 gateway and the mounted filesystem. Posters need `vaulthalla-preview-media`, as before.
