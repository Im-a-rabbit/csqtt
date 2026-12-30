-- selene: allow(undefined_variable)
local cfg = type(vim.g.rustaceanvim) == "function" and vim.g.rustaceanvim() or vim.g.rustaceanvim or {}
-- selene: allow(undefined_variable, unscoped_variables)
vim.g.rustaceanvim = vim.tbl_deep_extend("force", cfg, {
	server = {
		default_settings = {
			["rust-analyzer"] = {
				cargo = {
					target = "x86_64-unknown-linux-gnu",
				},
			},
		},
	},
})
