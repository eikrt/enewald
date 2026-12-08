-- Lowest layer: conservative defaults for every machine.
return {
  nls = std.mkDefault(true),
  tests = true,
}
