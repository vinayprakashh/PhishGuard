import React, { useState } from 'react';
import { StyleSheet, Text, TouchableOpacity, View } from 'react-native';
import { HighlightSpan } from '../types';

interface Props {
  text: string;
  highlights: HighlightSpan[];
}

export const HighlightedText: React.FC<Props> = ({ text, highlights }) => {
  const [selected, setSelected] = useState<HighlightSpan | null>(highlights[0] ?? null);

  if (!highlights.length) {
    return <Text style={styles.plainText}>{text}</Text>;
  }

  const segments: Array<{ content: string; span?: HighlightSpan }> = [];
  let cursor = 0;

  for (const h of highlights) {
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
              style={[
                styles.highlightBase,
                isHigh ? styles.highlightHigh : styles.highlightMedium,
              ]}
            >
              {seg.content}
            </Text>
          );
        })}
      </Text>

      {selected && (
        <View
          style={[
            styles.popoverCard,
            selected.severity === 'high' ? styles.popoverHigh : styles.popoverMedium,
          ]}
        >
          <View style={styles.popoverHeader}>
            <Text style={styles.popoverBadge}>
              {selected.severity === 'high' ? 'CRITICAL TRICK' : 'SUSPICIOUS'} · {selected.category}
            </Text>
            <TouchableOpacity onPress={() => setSelected(null)}>
              <Text style={styles.closeBtn}>✕</Text>
            </TouchableOpacity>
          </View>
          <Text style={styles.popoverTarget}>"{selected.text}"</Text>
          <Text style={styles.popoverReason}>{selected.reason}</Text>
        </View>
      )}
    </View>
  );
};

const styles = StyleSheet.create({
  plainText: {
    fontSize: 15,
    lineHeight: 23,
    color: '#1E293B',
  },
  highlightBase: {
    fontWeight: '600',
    textDecorationLine: 'underline',
    borderRadius: 4,
  },
  highlightHigh: {
    backgroundColor: '#FEE2E2',
    color: '#B91C1C',
    textDecorationColor: '#DC2626',
  },
  highlightMedium: {
    backgroundColor: '#FEF3C7',
    color: '#B45309',
    textDecorationColor: '#D97706',
  },
  popoverCard: {
    marginTop: 10,
    padding: 12,
    borderRadius: 10,
    borderLeftWidth: 4,
    backgroundColor: '#F8FAFC',
  },
  popoverHigh: {
    borderLeftColor: '#DC2626',
    backgroundColor: '#FEF2F2',
  },
  popoverMedium: {
    borderLeftColor: '#D97706',
    backgroundColor: '#FFFBEB',
  },
  popoverHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 4,
  },
  popoverBadge: {
    fontSize: 11,
    fontWeight: '700',
    color: '#475569',
    letterSpacing: 0.4,
  },
  closeBtn: {
    fontSize: 14,
    color: '#64748B',
    paddingHorizontal: 4,
  },
  popoverTarget: {
    fontSize: 13,
    fontWeight: '700',
    color: '#0F172A',
    marginBottom: 2,
  },
  popoverReason: {
    fontSize: 13,
    color: '#334155',
    lineHeight: 18,
  },
});
