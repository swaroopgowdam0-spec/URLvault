import React, { useState } from 'react';
import {
  Archive,
  ArchiveRestore,
  Check,
  Copy,
  ExternalLink,
  Globe,
  LayoutGrid,
  List,
  Lock,
  Pencil,
  Search,
  Star,
  Trash2,
} from 'lucide-react';
import type { CategoryRecord, TagRecord, UrlRecord } from '../types.ts';
import { extractHostname, formatRelativeDate, isSafeHttpUrl } from '../lib/api.ts';

interface UrlDirectoryProps {
  items: UrlRecord[];
  loading: boolean;
  categories: CategoryRecord[];
  tags: TagRecord[];
  canManage: boolean;
  isPrivateScope: boolean;
  searchQuery: string;
  selectedCategoryId: string;
  selectedTag: string;
  sortBy: string;
  onSearchChange: (q: string) => void;
  onCategoryChange: (id: string) => void;
  onTagChange: (slug: string) => void;
  onSortChange: (sort: string) => void;
  onOpenUrl: (url: UrlRecord) => void;
  onCopyUrl: (url: UrlRecord) => void;
  onEdit: (url: UrlRecord) => void;
  onDelete: (url: UrlRecord) => void;
  onToggleFavourite: (url: UrlRecord) => void;
  onToggleArchive: (url: UrlRecord) => void;
  onAddNew: () => void;
  searchInputRef?: React.RefObject<HTMLInputElement | null>;
  emptyTitle?: string;
  emptyDescription?: string;
}

export function UrlDirectory({
  items,
  loading,
  categories,
  tags,
  canManage,
  isPrivateScope,
  searchQuery,
  selectedCategoryId,
  selectedTag,
  sortBy,
  onSearchChange,
  onCategoryChange,
  onTagChange,
  onSortChange,
  onOpenUrl,
  onCopyUrl,
  onEdit,
  onDelete,
  onToggleFavourite,
  onToggleArchive,
  onAddNew,
  searchInputRef,
  emptyTitle = 'No URLs found',
  emptyDescription = 'Try adjusting your search or filters, or add a new URL to get started.',
}: UrlDirectoryProps) {
  const [viewMode, setViewMode] = useState<'grid' | 'table'>('grid');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = (url: UrlRecord) => {
    onCopyUrl(url);
    setCopiedId(url.id);
    window.setTimeout(() => setCopiedId((prev) => (prev === url.id ? null : prev)), 1800);
  };

  return (
    <div className="space-y-5">
      {/* Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center gap-3">
        <div className="relative flex-1 min-w-0">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            ref={searchInputRef}
            type="search"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder={
              isPrivateScope
                ? 'Search private vault URLs, titles, tags...'
                : 'Search URLs, titles, categories, tags...'
            }
            className="w-full rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 pl-10 pr-4 py-2 text-sm text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <select
            aria-label="Filter by category"
            value={selectedCategoryId}
            onChange={(e) => onCategoryChange(e.target.value)}
            className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-2 text-xs text-slate-700 dark:text-slate-200 focus:border-blue-600 focus:outline-none"
          >
            <option value="">All categories</option>
            {categories.map((cat) => (
              <option key={cat.id} value={cat.id}>
                {cat.name}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by tag"
            value={selectedTag}
            onChange={(e) => onTagChange(e.target.value)}
            className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-2 text-xs text-slate-700 dark:text-slate-200 focus:border-blue-600 focus:outline-none"
          >
            <option value="">All tags</option>
            {tags.map((tag) => (
              <option key={tag.id} value={tag.slug}>
                {tag.name}
              </option>
            ))}
          </select>

          <select
            aria-label="Sort URLs"
            value={sortBy}
            onChange={(e) => onSortChange(e.target.value)}
            className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3 py-2 text-xs text-slate-700 dark:text-slate-200 focus:border-blue-600 focus:outline-none"
          >
            <option value="created_desc">Newest first</option>
            <option value="created_asc">Oldest first</option>
            <option value="title_asc">Title A–Z</option>
            <option value="title_desc">Title Z–A</option>
            <option value="recent_access">Recently accessed</option>
            <option value="favourites">Favourites first</option>
          </select>

          <div className="flex items-center rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-0.5">
            <button
              type="button"
              onClick={() => setViewMode('grid')}
              aria-label="Grid view"
              className={`rounded-md p-1.5 transition-colors ${
                viewMode === 'grid'
                  ? 'bg-slate-100 text-slate-900 dark:bg-slate-800 dark:text-slate-100'
                  : 'text-slate-400 hover:text-slate-700 dark:hover:text-slate-200'
              }`}
            >
              <LayoutGrid className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => setViewMode('table')}
              aria-label="Table view"
              className={`rounded-md p-1.5 transition-colors ${
                viewMode === 'table'
                  ? 'bg-slate-100 text-slate-900 dark:bg-slate-800 dark:text-slate-100'
                  : 'text-slate-400 hover:text-slate-700 dark:hover:text-slate-200'
              }`}
            >
              <List className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Loading skeleton */}
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {Array.from({ length: 6 }).map((_, i) => (
            <div
              key={i}
              className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3"
            >
              <div className="h-4 w-2/3 rounded bg-slate-100 dark:bg-slate-800 animate-pulse" />
              <div className="h-3 w-1/2 rounded bg-slate-100 dark:bg-slate-800 animate-pulse" />
              <div className="h-3 w-full rounded bg-slate-100 dark:bg-slate-800 animate-pulse" />
            </div>
          ))}
        </div>
      ) : items.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 dark:border-slate-700 bg-white/60 dark:bg-slate-900/40 py-16 px-6 text-center">
          <p className="text-sm font-semibold text-slate-800 dark:text-slate-200">{emptyTitle}</p>
          <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 max-w-sm mx-auto leading-relaxed">
            {emptyDescription}
          </p>
          {canManage && (
            <button
              type="button"
              onClick={onAddNew}
              className="mt-5 rounded-lg bg-blue-600 hover:bg-blue-700 px-4 py-2 text-xs font-medium text-white transition-colors"
            >
              Add URL
            </button>
          )}
        </div>
      ) : viewMode === 'grid' ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {items.map((item) => {
            const safe = isSafeHttpUrl(item.destinationUrl);
            return (
              <article
                key={item.id}
                className="group rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex flex-col justify-between gap-3.5 hover:border-slate-300 dark:hover:border-slate-700 transition-colors"
              >
                <div className="space-y-1.5 min-w-0">
                  <div className="flex items-start justify-between gap-2">
                    <button
                      type="button"
                      disabled={!safe}
                      onClick={() => onOpenUrl(item)}
                      className="text-left text-sm font-semibold text-slate-900 dark:text-slate-100 hover:text-blue-600 dark:hover:text-blue-400 transition-colors line-clamp-1 disabled:cursor-not-allowed"
                    >
                      {item.title}
                    </button>
                    <div className="flex items-center gap-1.5 shrink-0 text-slate-400">
                      {item.isFavourite && (
                        <Star className="w-3.5 h-3.5 text-amber-500 fill-amber-500" aria-label="Favourite" />
                      )}
                      {item.status === 'archived' && (
                        <Archive className="w-3.5 h-3.5 text-slate-400" aria-label="Archived" />
                      )}
                      {item.visibility === 'private' ? (
                        <Lock className="w-3.5 h-3.5 text-slate-600 dark:text-slate-300" aria-label="Private" />
                      ) : (
                        <Globe className="w-3.5 h-3.5 text-slate-400" aria-label="Public" />
                      )}
                    </div>
                  </div>

                  <p className="font-mono text-xs text-slate-500 dark:text-slate-400 truncate">
                    {extractHostname(item.destinationUrl)}
                  </p>

                  {item.description && (
                    <p className="text-xs text-slate-600 dark:text-slate-400 line-clamp-2 leading-relaxed">
                      {item.description}
                    </p>
                  )}
                </div>

                <div className="space-y-3 pt-2 border-t border-slate-100 dark:border-slate-800/80">
                  <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    <span>{item.visibility === 'private' ? 'Private' : 'Public'}</span>
                    {item.categoryName && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="truncate max-w-[120px]">{item.categoryName}</span>
                      </>
                    )}
                    {item.tags.length > 0 && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="truncate max-w-[140px]">
                          {item.tags.map((t) => t.name).join(', ')}
                        </span>
                      </>
                    )}
                    <span aria-hidden="true">·</span>
                    <span className="tabular-nums">{item.accessCount} opens</span>
                  </div>

                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        disabled={!safe}
                        onClick={() => onOpenUrl(item)}
                        className="inline-flex items-center gap-1 rounded-md bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 px-2.5 py-1 text-xs font-medium text-slate-800 dark:text-slate-100 transition-colors disabled:opacity-40 whitespace-nowrap"
                      >
                        <ExternalLink className="w-3 h-3" />
                        Open
                      </button>
                      <button
                        type="button"
                        onClick={() => handleCopy(item)}
                        className="inline-flex items-center gap-1 rounded-md px-2.5 py-1 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
                      >
                        {copiedId === item.id ? (
                          <Check className="w-3 h-3 text-emerald-600" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        {copiedId === item.id ? 'Copied' : 'Copy'}
                      </button>
                    </div>

                    {canManage && (
                      <div className="flex items-center gap-0.5">
                        <button
                          type="button"
                          onClick={() => onToggleFavourite(item)}
                          aria-label={item.isFavourite ? 'Remove favourite' : 'Add favourite'}
                          className="rounded-md p-1.5 text-slate-400 hover:text-amber-500 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                        >
                          <Star className={`w-3.5 h-3.5 ${item.isFavourite ? 'text-amber-500 fill-amber-500' : ''}`} />
                        </button>
                        <button
                          type="button"
                          onClick={() => onEdit(item)}
                          aria-label={`Edit ${item.title}`}
                          className="rounded-md p-1.5 text-slate-400 hover:text-slate-800 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onToggleArchive(item)}
                          aria-label={item.status === 'archived' ? 'Restore URL' : 'Archive URL'}
                          className="rounded-md p-1.5 text-slate-400 hover:text-slate-800 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                        >
                          {item.status === 'archived' ? (
                            <ArchiveRestore className="w-3.5 h-3.5" />
                          ) : (
                            <Archive className="w-3.5 h-3.5" />
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => onDelete(item)}
                          aria-label={`Delete ${item.title}`}
                          className="rounded-md p-1.5 text-slate-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              </article>
            );
          })}
        </div>
      ) : (
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                <th className="py-3 px-4 font-medium">Title & Host</th>
                <th className="py-3 px-4 font-medium">Scope</th>
                <th className="py-3 px-4 font-medium">Category</th>
                <th className="py-3 px-4 font-medium text-right">Opens</th>
                <th className="py-3 px-4 font-medium">Last accessed</th>
                <th className="py-3 px-4 font-medium text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {items.map((item) => (
                <tr key={item.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="py-3 px-4 max-w-[320px]">
                    <div className="flex items-center gap-1.5">
                      {item.isFavourite && (
                        <Star className="w-3 h-3 text-amber-500 fill-amber-500 shrink-0" />
                      )}
                      <button
                        type="button"
                        onClick={() => onOpenUrl(item)}
                        className="font-medium text-slate-900 dark:text-slate-100 hover:text-blue-600 dark:hover:text-blue-400 truncate"
                      >
                        {item.title}
                      </button>
                    </div>
                    <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      {extractHostname(item.destinationUrl)}
                    </div>
                  </td>
                  <td className="py-3 px-4 whitespace-nowrap text-slate-600 dark:text-slate-300">
                    <span className="inline-flex items-center gap-1.5">
                      {item.visibility === 'private' ? (
                        <Lock className="w-3.5 h-3.5" />
                      ) : (
                        <Globe className="w-3.5 h-3.5" />
                      )}
                      {item.visibility === 'private' ? 'Private' : 'Public'}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-slate-600 dark:text-slate-300 whitespace-nowrap">
                    {item.categoryName || '—'}
                  </td>
                  <td className="py-3 px-4 font-mono tabular-nums text-right text-slate-600 dark:text-slate-300">
                    {item.accessCount}
                  </td>
                  <td className="py-3 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                    {formatRelativeDate(item.lastAccessedAt)}
                  </td>
                  <td className="py-3 px-4 text-right whitespace-nowrap space-x-1">
                    <button
                      type="button"
                      onClick={() => onOpenUrl(item)}
                      aria-label={`Open ${item.title}`}
                      className="rounded p-1.5 text-slate-500 hover:text-blue-600 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      <ExternalLink className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => handleCopy(item)}
                      aria-label={`Copy ${item.title}`}
                      className="rounded p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      {copiedId === item.id ? (
                        <Check className="w-3.5 h-3.5 text-emerald-600" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                    {canManage && (
                      <>
                        <button
                          type="button"
                          onClick={() => onEdit(item)}
                          aria-label={`Edit ${item.title}`}
                          className="rounded p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => onDelete(item)}
                          aria-label={`Delete ${item.title}`}
                          className="rounded p-1.5 text-slate-500 hover:text-red-600 hover:bg-slate-100 dark:hover:bg-slate-800"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
