# Logo

![Kodsync](brand/lockup.svg)

Two kodama spirits: a pale one in front and a sage one behind. Sync is shown as a
pair instead of arrows: a second spirit answers from another device. The mark on its own:

![Kodsync mark](brand/mark.svg)

The spirits are our own flat drawing: one body color and one flat shade tone each, no gradients,
and head and body drawn as one seamless silhouette with a thin edge. The two heads differ: the
front one a full circle, the one behind rounded and slightly wider at the top. Both sit on a
short, stubby body. Each has
uneven black holes for eyes and mouth, thin arms and short legs. Kodama spirits are strongly tied
to Studio Ghibli's films, so get a legal check (copyright and trademark) before the logo is used
on app icons or store listings.

The background is transparent so the mark sits on any app icon or page. Palette: front spirit
body `#F4F6EF`, shade `#D3DCD2`, edge `#9AA89E`; spirit behind body `#B9D3C4`, shade `#97BBA8`,
edge `#6F927F`; holes `#101614`; wordmark teal-slate `#23484A`.

## Files

All in `docs/brand/`. The SVGs are the sources; every other file is exported from them.

| File | Use |
| --- | --- |
| `mark.svg` | The mark on a 128 by 128 grid, transparent |
| `lockup.svg` | The mark with the wordmark, transparent |
| `png/mark-{16,32,48,64,128,256,512,1024}.png` | App icons, avatars, social images, transparent |
| `png/lockup-{64,128,256,512}.png` | Headers and banners, by height, transparent |
| `jpg/mark-{256,512,1024}.jpg`, `jpg/lockup-{128,256,512}.jpg` | Where transparency is not supported, on white |
| `favicon.ico` | Web favicon, 16, 32, 48 and 256 px |

The wordmark is set in Inter SemiBold, converted to outlined paths so it renders the same
everywhere. Inter is close to the system fonts GitHub uses for its pages, so the logo matches the
README; use Inter for any other Kodsync text that needs a fixed font. Inter is licensed under the
SIL Open Font License, Version 1.1.

To export again after changing an SVG (needs `rsvg-convert` and ImageMagick):

```
cd docs/brand
for s in 16 32 48 64 128 256 512 1024; do rsvg-convert -w $s -h $s mark.svg -o png/mark-$s.png; done
for h in 64 128 256 512; do rsvg-convert -h $h lockup.svg -o png/lockup-$h.png; done
for s in 256 512 1024; do magick png/mark-$s.png -background white -alpha remove -alpha off -quality 92 jpg/mark-$s.jpg; done
for h in 128 256 512; do magick png/lockup-$h.png -background white -alpha remove -alpha off -quality 92 jpg/lockup-$h.jpg; done
magick png/mark-16.png png/mark-32.png png/mark-48.png png/mark-256.png favicon.ico
```

ImageMagick stores the 256 px icon entry uncompressed (about 280 KB). The committed
`favicon.ico` embeds the PNG files instead, which keeps it under 20 KB.
