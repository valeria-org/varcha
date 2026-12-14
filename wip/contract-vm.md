# Archived VM layout rules

All VM instructions in a layout share a single profile, including version, byte order, grouping options and extension masks. This includes separate blocks because internal references can cross block boundaries. Select the common feature set before constructing the instructions. Use separate layout calls for independent dialects. A conflict returns `Profile` at the first incompatible statement before writing output. Raw data and labels carry no profile.

VM `pop` and `push` count stack items. Return `None` for unknown arity.
