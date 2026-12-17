
from PIL import Image, ImageDraw

SIZE = 256

# Create dark gradient background
img = Image.new("RGB", (SIZE, SIZE))
pixels = img.load()

for y in range(SIZE):
    for x in range(SIZE):
        t = (x + y) / (2 * SIZE)
        pixels[x, y] = (
            int(9 + 15 * t),
            int(15 + 5 * t),
            int(42 + 35 * t)
        )

draw = ImageDraw.Draw(img)

# Shield outline
shield = [
    (128, 25), (207, 58), (197, 153),
    (171, 204), (128, 232), (85, 204),
    (59, 153), (49, 58)
]

draw.polygon(shield, fill=(15, 43, 88))
draw.line(shield + [shield[0]], fill=(48, 190, 255), width=9, joint="curve")

# Lock body
draw.rounded_rectangle(
    (88, 111, 168, 178),
    radius=13,
    fill=(93, 91, 245),
    outline=(135, 183, 255),
    width=4
)

# Lock shackle
draw.arc(
    (99, 68, 157, 140),
    start=180,
    end=360,
    fill=(95, 210, 255),
    width=12
)

# Keyhole
draw.ellipse((119, 130, 137, 148), fill=(12, 25, 55))
draw.rounded_rectangle(
    (124, 143, 132, 160),
    radius=3,
    fill=(12, 25, 55)
)

# Save multiple icon sizes
img.save(
    "pixelvault.ico",
    format="ICO",
    sizes=[(16, 16), (32, 32), (48, 48),
           (64, 64), (128, 128), (256, 256)]
)

print("PixelVault icon created successfully!")
