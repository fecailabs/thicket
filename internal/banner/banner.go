package banner

const art = `   __  __    _      __        __
  / /_/ /_  (_)____/ /_____  / /_
 / __/ __ \/ / ___/ //_/ _ \/ __/
/ /_/ / / / / /__/ ,< /  __/ /_
\__/_/ /_/_/\___/_/|_|\___/\__/`

const tagline = "github.com/fecailabs"

func Render(version string, color bool) string {
	if color {
		return "\n\x1b[32;1m" + art + "\x1b[0m  \x1b[90mv" + version + "\x1b[0m\n\n\t\t\x1b[90m" + tagline + "\x1b[0m\n"
	}
	return "\n" + art + "  v" + version + "\n\n\t\t" + tagline + "\n"
}
