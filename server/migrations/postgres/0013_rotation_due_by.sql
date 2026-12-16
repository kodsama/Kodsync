-- Which device a removal or key change left the pool due for, so only it or the
-- owner may rotate. NULL when the sweep made the pool due.
ALTER TABLE pools ADD COLUMN rotation_due_by TEXT;
