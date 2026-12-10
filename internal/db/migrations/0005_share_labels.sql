-- Optional owner-only label on a share link, sealed end to end by the
-- owner's browser (same format as requests.label_meta: 176 or 304 bytes,
-- HPKE to the link label key with info "dropr/v1 label " || shareId).
ALTER TABLE shares ADD COLUMN label_meta BLOB
    CHECK (label_meta IS NULL OR length(label_meta) BETWEEN 49 AND 512);
