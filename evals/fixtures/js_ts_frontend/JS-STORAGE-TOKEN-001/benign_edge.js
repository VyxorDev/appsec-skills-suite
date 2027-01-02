export function savePreferences(prefs) {
  localStorage.setItem("ui_density", prefs.density);
  localStorage.setItem("theme_mode", prefs.theme);
}
