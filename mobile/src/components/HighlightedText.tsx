import React, { useEffect, useState } from 'react';
import { StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { HighlightSpan } from '../types';

interface Props {
  text: string;
  highlights: HighlightSpan[];
}

export const HighlightedText: React.FC<Props> = React.memo(({ text, highlights }) => {
  const [selected, setSelected] = useState<HighlightSpan | null>(highlights[0] ?? null);

  useEffect(() => {
    setSelected(highlights[0] ?? null);
  }, [text, highlights]);

  if (!highlights.length) {
    return <Text style={styles.plainText}>{text}</Text>;
  }

  const segments: Array<{ content: string; span?: HighlightSpan }> = [];
  let cursor = 0;

  for (const h of highlights) {
    if (h.end <= h.start || h.start < cursor || h.end > text.length) continue;
    if (h.start > cursor) {
      segments.push({ content: text.slice(cursor, h.start) });
    }
    segments.push({ content: text.slice(h.start, h.end), span: h });
    cursor = h.end;
  }
  if (cursor < text.length) {
    segments.push({ content: text.slice(cursor) });
  }

  return (
    <View>
      <Text style={styles.plainText}>
        {segments.map((seg, idx) => {
          if (!seg.span) {
            return <Text key={idx}>{seg.content}</Text>;
          }
          const isHigh = seg.span.severity === 'high';
          return (
            <Text
              key={idx}
              onPress={() => setSelected(seg.span!)}
              style={[styles.hlBase, isHigh ? styles.hlHigh : styles.hlMed]}
            >
              {seg.content}
            </Text>
          );
        })}
      </Text>

      {selected && (
        <View style={[styles.tip, selected.severity === 'high' ? styles.tipHigh : styles.tipMed]}>
          <View style={styles.tipTop}>
            <Text style={styles.tipCat}>{selected.category}</Text>
            <TouchableOpacity onPress={() => setSelected(null)} hitSlop={{ top: 8, bottom: 8, left: 8, right: 8 }}>
              <Text style={styles.closeBtn}>✕</Text>
            </TouchableOpacity>
          </View>
          <Text style={styles.tipReason}>{selected.reason}</Text>
        </View>
      )}
    </View>
  );
});

const styles = StyleSheet.create({
  plainText: {
    fontSize: 14,
    lineHeight: 22,
    color: '#1E293B',
  },
  hlBase: {
    fontWeight: '700',
    textDecorationLine: 'underline',
  },
  hlHigh: {
    backgroundColor: '#FEE2E2',
    color: '#B91C1C',
    textDecorationColor: '#DC2626',
  },
  hlMed: {
    backgroundColor: '#FEF3C7',
    color: '#B45309',
    textDecorationColor: '#D97706',
  },
  tip: {
    marginTop: 8,
    padding: 10,
    borderRadius: 10,
    borderLeftWidth: 3,
  },
  tipHigh: {
    backgroundColor: '#FEF2F2',
    borderLeftColor: '#DC2626',
  },
  tipMed: {
    backgroundColor: '#FFFBEB',
    borderLeftColor: '#D97706',
  },
  tipTop: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 2,
  },
  tipCat: {
    fontSize: 11,
    fontWeight: '800',
    color: '#0F172A',
    textTransform: 'uppercase',
    letterSpacing: 0.4,
  },
  closeBtn: {
    fontSize: 13,
    color: '#64748B',
    paddingHorizontal: 4,
  },
  tipReason: {
    fontSize: 12.5,
    color: '#334155',
    lineHeight: 17,
  },
});
