// mapverse-native - The SPRX catalogue: which plugins load into which game.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later
//
// A plain INI, the same shape HyperHEN uses for sprx/catalog.ini, so an
// existing catalogue carries over: one section per title id, its plugins as
// an ordered list. The injector itself knows nothing about any game; this
// file is the whole of the per-game configuration, and the app edits it.
//
//   [PPSA01234]
//   plugin = overlay.sprx
//   plugin = trainer.sprx
//   enabled = 1
//
// A plugin value with no '/' resolves under <data>/plugins; an absolute path
// is taken as given. Titles keep the order they were added; plugins keep the
// order they were listed. Unknown keys are preserved on rewrite.

#pragma once

#include <map>
#include <string>
#include <vector>

namespace mapverse::inject
{

struct TitlePlugins
{
    std::string title;                // PPSA##### / CUSA##### (upper-cased)
    bool enabled = true;
    std::vector<std::string> plugins; // as written in the catalogue, in order
};

class Catalog
{
  public:
    // Reads the INI (missing file: an empty catalogue). Never throws.
    static Catalog load(const std::string &path);
    static Catalog parse(const std::string &text);

    bool save(const std::string &path) const;
    std::string serialize() const;

    const std::vector<TitlePlugins> &titles() const
    {
        return titles_;
    }
    // The plugins mapped to a title, each resolved to a full path under
    // <data>/plugins unless it is already absolute. Empty when disabled or
    // unmapped.
    std::vector<std::string> resolved(const std::string &title, const std::string &data_root) const;

    bool has(const std::string &title) const;
    int plugin_count() const;

    // Adds a plugin to a title (creating the title), refusing a duplicate.
    // Returns false (and leaves the catalogue untouched) for a bad title id
    // or a plugin name with a path-escaping component.
    bool add(const std::string &title, const std::string &plugin);
    // Removes one plugin, or (empty plugin) the whole title. False if absent.
    bool remove(const std::string &title, const std::string &plugin = {});
    void set_enabled(const std::string &title, bool enabled);

    // A title id is PPSA/CUSA/NPXS-style: 4 letters then digits, or the
    // 9-char CUSAxxxxx form. Upper-cased in place of validation elsewhere.
    static bool valid_title(const std::string &title);
    // A plugin reference is safe: no "..", no leading "/" unless a plain
    // absolute path, and it ends in .sprx or .prx.
    static bool valid_plugin(const std::string &plugin);

  private:
    TitlePlugins *find(const std::string &title);
    const TitlePlugins *find(const std::string &title) const;
    std::vector<TitlePlugins> titles_;
    // Keys other than plugin/enabled, kept per title so a rewrite loses nothing.
    std::map<std::string, std::vector<std::pair<std::string, std::string>>> extra_;
};

} // namespace mapverse::inject
