const HEADER_IMAGE_QUERY = `
  SELECT m.public_id
  FROM site_promotions p
  JOIN media_assets m ON m.id = p.media_asset_id
  WHERE p.is_active = TRUE
    AND p.placement = 'header'
    AND m.resource_type = 'image'
  ORDER BY p.sort_order ASC, p.created_at DESC
  LIMIT 1
`;

async function getHeaderPreviewImageUrl({ pool, cloudinary, cloudinaryReady }) {
  if (!cloudinaryReady()) return null;
  const { rows } = await pool.query(HEADER_IMAGE_QUERY);
  const image = rows[0];
  if (!image?.public_id) return null;
  return cloudinary.url(image.public_id, {
    secure: true,
    type: "upload",
    resource_type: "image",
    format: "jpg",
    transformation: [{ width: 1200, height: 630, crop: "fill", gravity: "auto" }],
  });
}

module.exports = { getHeaderPreviewImageUrl };
