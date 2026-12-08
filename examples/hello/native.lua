return std.system {
  options = {},
  packages = function()
    return { hello = require("recipes/hello") }
  end,
}
