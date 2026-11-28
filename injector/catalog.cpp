// mapverse-native - The SPRX catalogue: which plugins load into which game.
// Copyright (C) 2026 BlackBearReloaded
// SPDX-License-Identifier: GPL-3.0-or-later

#include "injector/catalog.hpp"

#include "injector/protocol.hpp" // kPluginDir
#include "injector/file_store.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>

namespace mapverse::inject
{

namespace
{

std::string trim(const std::string &text)
{
    std::size_t a = 0, b = text.size();
    while (a < b && std::isspace(static_cast<unsigned char>(text[a])))
        ++a;
    while (b > a && std::isspace(static_cast<unsigned char>(text[b - 1])))
        --b;
    return text.substr(a, b - a);
}

std::string upper(std::string text)
{
    for (char &c : text)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return text;
}

bool ends_with(const std::string &text, const char *suffix)
{
    const std::string s = suffix;
    return text.size() >= s.size() && text.compare(text.size() - s.size(), s.size(), s) == 0;
}

bool has_dotdot(const std::string &path)
{
    std::size_t at = 0;
    while (at < path.size())
    {
        std::size_t slash = path.find('/', at);
        if (slash == std::string::npos)
            slash = path.size();
        if (path.compare(at, slash - at, "..") == 0)
            return true;
        at = slash + 1;
    }
    return false;
}

} // namespace

bool Catalog::valid_title(const std::string &title)
{
    if (title.size() != 9)
        return false;
    for (std::size_t i = 0; i < 4; ++i)
        if (std::isalpha(static_cast<unsigned char>(title[i])) == 0)
            return false;
    for (std::size_t i = 4; i < title.size(); ++i)
        if (std::isdigit(static_cast<unsigned char>(title[i])) == 0)
            return false;
    return true;
}

bool Catalog::valid_plugin(const std::string &plugin)
{
    if (plugin.empty() || plugin.size() > 512 || has_dotdot(plugin))
        return false;
    for (unsigned char c : plugin)
        if (c <= 0x20 || c == 0x7f || c == '\\' || c == '[' || c == ']')
            return false;
    const std::string lower = [&]
    {
        std::string l = plugin;
        for (char &c : l)
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return l;
    }();
    return ends_with(lower, ".sprx") || ends_with(lower, ".prx");
}

Catalog Catalog::parse(const std::string &text)
{
    Catalog catalog;
    std::string section;
    std::size_t at = 0;
    while (at <= text.size())
    {
        std::size_t end = text.find('\n', at);
        if (end == std::string::npos)
            end = text.size();
        std::string line = trim(text.substr(at, end - at));
        at = end + 1;
        if (line.empty() || line[0] == ';' || line[0] == '#')
        {
            if (at > text.size())
                break;
            continue;
        }
        if (line.front() == '[' && line.back() == ']')
        {
            section = upper(trim(line.substr(1, line.size() - 2)));
            if (valid_title(section) && catalog.find(section) == nullptr)
            {
                TitlePlugins title;
                title.title = section;
                catalog.titles_.push_back(std::move(title));
            }
            if (at > text.size())
                break;
            continue;
        }
        const std::size_t eq = line.find('=');
        if (eq == std::string::npos || section.empty())
        {
            if (at > text.size())
                break;
            continue;
        }
        const std::string key = trim(line.substr(0, eq));
        const std::string value = trim(line.substr(eq + 1));
        TitlePlugins *title = catalog.find(section);
        if (title == nullptr)
        {
            if (at > text.size())
                break;
            continue;
        }
        if (key == "plugin" || key == "sprx")
        {
            if (valid_plugin(value) && std::find(title->plugins.begin(), title->plugins.end(), value) ==
                                      title->plugins.end())
                title->plugins.push_back(value);
        }
        else if (key == "enabled")
        {
            title->enabled = value != "0" && value != "false" && value != "no";
        }
        else
        {
            catalog.extra_[section].emplace_back(key, value);
        }
        if (at > text.size())
            break;
    }
    return catalog;
}

Catalog Catalog::load(const std::string &path)
{
    std::string text;
    if (FILE *file = std::fopen(path.c_str(), "rb"))
    {
        char buffer[8192];
        std::size_t n = 0;
        while ((n = std::fread(buffer, 1, sizeof buffer, file)) > 0)
            text.append(buffer, n);
        std::fclose(file);
    }
    return parse(text);
}

std::string Catalog::serialize() const
{
    std::string out = "; Mapverse SPRX catalogue - which plugins load into which game.\n"
                      "; One section per title id; plugins load in the order listed.\n"
                      "; For hardware you own.\n";
    for (const TitlePlugins &title : titles_)
    {
        out += "\n[" + title.title + "]\n";
        if (!title.enabled)
            out += "enabled = 0\n";
        for (const std::string &plugin : title.plugins)
            out += "plugin = " + plugin + "\n";
        const auto extra = extra_.find(title.title);
        if (extra != extra_.end())
            for (const auto &[key, value] : extra->second)
                out += key + " = " + value + "\n";
    }
    return out;
}

bool Catalog::save(const std::string &path) const
{
    return save_text_atomic(path, serialize());
}

TitlePlugins *Catalog::find(const std::string &title)
{
    for (TitlePlugins &entry : titles_)
        if (entry.title == title)
            return &entry;
    return nullptr;
}

const TitlePlugins *Catalog::find(const std::string &title) const
{
    for (const TitlePlugins &entry : titles_)
        if (entry.title == title)
            return &entry;
    return nullptr;
}

bool Catalog::has(const std::string &title) const
{
    return find(upper(title)) != nullptr;
}

int Catalog::plugin_count() const
{
    int count = 0;
    for (const TitlePlugins &title : titles_)
        count += static_cast<int>(title.plugins.size());
    return count;
}

std::vector<std::string> Catalog::resolved(const std::string &title,
                                           const std::string &data_root) const
{
    std::vector<std::string> out;
    const TitlePlugins *entry = find(upper(title));
    if (entry == nullptr || !entry->enabled)
        return out;
    for (const std::string &plugin : entry->plugins)
    {
        if (plugin.empty())
            continue;
        out.push_back(plugin.front() == '/' ? plugin
                                            : data_root + "/" + kPluginDir + "/" + plugin);
    }
    return out;
}

bool Catalog::add(const std::string &title_in, const std::string &plugin)
{
    const std::string title = upper(title_in);
    if (!valid_title(title) || !valid_plugin(plugin))
        return false;
    TitlePlugins *entry = find(title);
    if (entry == nullptr)
    {
        TitlePlugins created;
        created.title = title;
        titles_.push_back(std::move(created));
        entry = &titles_.back();
    }
    if (std::find(entry->plugins.begin(), entry->plugins.end(), plugin) != entry->plugins.end())
        return false;
    entry->plugins.push_back(plugin);
    return true;
}

bool Catalog::remove(const std::string &title_in, const std::string &plugin)
{
    const std::string title = upper(title_in);
    const auto at = std::find_if(titles_.begin(), titles_.end(),
                                 [&](const TitlePlugins &e) { return e.title == title; });
    if (at == titles_.end())
        return false;
    if (plugin.empty())
    {
        titles_.erase(at);
        extra_.erase(title);
        return true;
    }
    const auto plugin_at = std::find(at->plugins.begin(), at->plugins.end(), plugin);
    if (plugin_at == at->plugins.end())
        return false;
    at->plugins.erase(plugin_at);
    return true;
}

void Catalog::set_enabled(const std::string &title_in, bool enabled)
{
    if (TitlePlugins *entry = find(upper(title_in)))
        entry->enabled = enabled;
}

} // namespace mapverse::inject
