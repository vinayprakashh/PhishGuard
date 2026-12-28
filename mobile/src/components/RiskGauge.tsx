import React from 'react';
import { StyleSheet, Text, View } from 'react-native';
import { Verdict } from '../types';

interface Props {
  score: number;
  verdict: Verdict;
  attackType: string;
}

export const RiskGauge: React.FC<Props> = React.memo(({ score, verdict, attackType }) => {
  const palette =
    verdict === 'phishing'
      ? { bar: '#DC2626', bg: '#FEF2F2', border: '#FECACA', text: '#991B1B', label: 'PHISHING' }
      : verdict === 'suspicious'
      ? { bar: '#D97706', bg: '#FFFBEB', border: '#FDE68A', text: '#92400E', label: 'SUSPICIOUS' }
      : { bar: '#16A34A', bg: '#F0FDF4', border: '#BBF7D0', text: '#166534', label: 'NO KNOWN WARNING SIGNS' };

  return (
    <View style={[styles.container, { backgroundColor: palette.bg, borderColor: palette.border }]}>
      <View style={styles.row}>
        <View style={styles.left}>
          <View style={[styles.dot, { backgroundColor: palette.bar }]} />
          <Text style={[styles.label, { color: palette.text }]}>{palette.label}</Text>
          {verdict !== 'safe' && (
            <Text style={styles.attack} numberOfLines={1}>· {attackType}</Text>
          )}
        </View>
        <Text style={[styles.score, { color: palette.bar }]}>
          {score}<Text style={styles.denom}>/100</Text>
        </Text>
      </View>
      <View style={styles.track}>
        <View style={[styles.fill, { width: `${Math.max(4, score)}%`, backgroundColor: palette.bar }]} />
      </View>
    </View>
  );
});

const styles = StyleSheet.create({
  container: {
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 11,
    borderWidth: 1,
    marginBottom: 10,
  },
  row: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 8,
  },
  left: {
    flexDirection: 'row',
    alignItems: 'center',
    flex: 1,
    marginRight: 8,
  },
  dot: {
    width: 8,
    height: 8,
    borderRadius: 4,
    marginRight: 7,
  },
  label: {
    fontSize: 12,
    fontWeight: '800',
    letterSpacing: 0.5,
  },
  attack: {
    fontSize: 12,
    fontWeight: '600',
    color: '#475569',
    marginLeft: 5,
    flexShrink: 1,
  },
  score: {
    fontSize: 20,
    fontWeight: '900',
  },
  denom: {
    fontSize: 12,
    fontWeight: '600',
    color: '#64748B',
  },
  track: {
    height: 6,
    borderRadius: 999,
    backgroundColor: 'rgba(15, 23, 42, 0.08)',
    overflow: 'hidden',
  },
  fill: {
    height: '100%',
    borderRadius: 999,
  },
});
