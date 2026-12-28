-- 0086: the boxes of the network map are larger (queue 101): the places put by
-- hand are moved apart by the same measure, so that nothing covers anything.
-- They are of the tree drawn from left to right; the one drawn from top to
-- bottom keeps its own ('<view>:down').
UPDATE topology_layout SET x = x * 1.4, y = y * 1.9;
